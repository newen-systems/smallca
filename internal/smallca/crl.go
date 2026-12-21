package smallca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Offline revocation: a revocation database (JSON) beside the issuer, and
// X.509 v2 CRLs signed from it. There is no OCSP and no listener: publish the
// CRL file wherever clients fetch it.

// crlReasons are the RFC 5280 section 5.3.1 reason codes smallca records.
// certificateHold (6) and removeFromCRL (8) are left out: the database is
// append-only, so nothing is ever put on hold or taken off a CRL.
var crlReasons = map[string]int{
	"unspecified":          0,
	"keyCompromise":        1,
	"cACompromise":         2,
	"affiliationChanged":   3,
	"superseded":           4,
	"cessationOfOperation": 5,
	"privilegeWithdrawn":   9,
	"aACompromise":         10,
}

// crlReasonNames maps codes back to names for output.
func crlReasonName(code int) string {
	for n, c := range crlReasons {
		if c == code {
			return n
		}
	}
	return fmt.Sprintf("reason %d", code)
}

// crlEntry is one revoked certificate in the database.
type crlEntry struct {
	Serial    string    `json:"serial"` // decimal
	RevokedAt time.Time `json:"revoked_at"`
	Reason    string    `json:"reason"`
	Subject   string    `json:"subject,omitempty"`
}

// crlDB is the revocation database of one issuer.
type crlDB struct {
	SchemaVersion int        `json:"schema_version"`
	Issuer        string     `json:"issuer_id"`  // see issuerID
	Number        int64      `json:"crl_number"` // the last CRL number used
	Revoked       []crlEntry `json:"revoked"`
}

// issuerID identifies an issuer by its subject and public key, not its
// certificate, so a CA re-issued with the same key keeps its database.
func issuerID(c *x509.Certificate) string {
	h := sha256.New()
	h.Write(c.RawSubject)
	h.Write(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// DefaultCRLDB is the database path for an issuer certificate: beside it,
// with the extension replaced by .crl-db.json (ca/root.crt -> ca/root.crl-db.json).
func DefaultCRLDB(issuerCert string) string {
	return strings.TrimSuffix(issuerCert, filepath.Ext(issuerCert)) + ".crl-db.json"
}

// loadCRLDB reads the database at path, or returns an empty one for issuer
// when the file does not exist. A database of another issuer is an error.
func loadCRLDB(path string, issuer *x509.Certificate) (*crlDB, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator names the database
	if errors.Is(err, os.ErrNotExist) {
		return &crlDB{SchemaVersion: 1, Issuer: issuerID(issuer), Revoked: []crlEntry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var db crlDB
	if err := json.Unmarshal(b, &db); err != nil {
		return nil, fmt.Errorf("revocation database %s: %w", path, err)
	}
	if db.Issuer != issuerID(issuer) {
		return nil, fmt.Errorf("revocation database %s belongs to another issuer (subject or key differ from %s)", path, issuer.Subject)
	}
	if db.Revoked == nil {
		db.Revoked = []crlEntry{}
	}
	return &db, nil
}

func (db *crlDB) bytes() []byte {
	b, _ := json.MarshalIndent(db, "", "  ") // a struct of plain fields always marshals
	return append(b, '\n')
}

func (db *crlDB) find(serial *big.Int) *crlEntry {
	want := serial.String()
	for i := range db.Revoked {
		if db.Revoked[i].Serial == want {
			return &db.Revoked[i]
		}
	}
	return nil
}

// lockTimeout is how long crl revoke and crl create wait for another run on
// the same database. lockStale is the age at which a lock is taken to be left
// by a killed run (a run takes seconds) and is removed, so a crash cannot
// stop scheduled CRL renewal until the CRL expires.
var (
	lockTimeout = 30 * time.Second
	lockStale   = 10 * time.Minute
)

// lockCRLDB takes an exclusive lock on path by creating path.lock, so that a
// crl create from a timer and a manual crl revoke cannot both rewrite the
// database and lose an entry. It works on every platform. The returned
// function releases the lock. A lock older than lockStale is removed.
func lockCRLDB(path string) (func(), error) {
	if dryRun {
		return func() {
			// A dry run writes nothing, so it takes no lock and has none to release.
		}, nil
	}
	lock := path + ".lock"
	if err := os.MkdirAll(filepath.Dir(lock), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockTimeout)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- beside the operator's database
		if err == nil {
			_ = f.Close() // the file's existence is the lock
			return func() { _ = os.Remove(lock) }, nil
		}
		if fi, serr := os.Stat(lock); errors.Is(err, os.ErrExist) && serr == nil && time.Since(fi.ModTime()) > lockStale {
			_ = os.Remove(lock) // left by a killed run; the next attempt takes it
			continue
		}
		if !errors.Is(err, os.ErrExist) || time.Now().After(deadline) {
			return nil, fmt.Errorf("revocation database is locked by another smallca run (%s); remove it if no run is active: %w", lock, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ParseSerial reads a serial number as decimal (as in smallca's JSON output),
// or as hex when it starts with 0x or holds colons (as certificate inspect
// prints it).
func ParseSerial(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	base, digits := 10, s
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		base, digits = 16, s[2:]
	case strings.Contains(s, ":"):
		base, digits = 16, strings.ReplaceAll(s, ":", "")
	}
	n, ok := new(big.Int).SetString(digits, base)
	if !ok || n.Sign() <= 0 {
		return nil, fmt.Errorf("%q is not a positive serial number (decimal, 0x hex or colon hex)", s)
	}
	return n, nil
}

// ---- crl revoke ----

// RevokeOptions are the crl revoke inputs.
type RevokeOptions struct {
	IssuerCert string
	DB         string // default DefaultCRLDB(IssuerCert)
	Serial     string
	CertPath   string
	Reason     string
}

// RevokeResult is the JSON output of crl revoke.
type RevokeResult struct {
	Changed   bool     `json:"changed"`
	DB        string   `json:"db"`
	Serial    string   `json:"serial"`
	Reason    string   `json:"reason"`
	RevokedAt string   `json:"revoked_at"`
	Count     int      `json:"revoked_count"`
	Warnings  []string `json:"warnings,omitempty"`
}

// Revoke records a certificate of the issuer as revoked. The database is
// append-only: a serial already recorded is kept as it is.
func Revoke(o RevokeOptions) (*RevokeResult, error) {
	if _, ok := crlReasons[o.Reason]; !ok {
		return nil, fmt.Errorf("unknown --reason %q, want one of %s", o.Reason, strings.Join(reasonList(), ", "))
	}
	issuer, err := readCert(o.IssuerCert)
	if err != nil {
		return nil, err
	}
	if !issuer.IsCA {
		return nil, errors.New("the issuer certificate is not a CA")
	}
	serial, subject, err := revokeTarget(o, issuer)
	if err != nil {
		return nil, err
	}
	path := o.DB
	if path == "" {
		path = DefaultCRLDB(o.IssuerCert)
	}
	unlock, err := lockCRLDB(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	db, err := loadCRLDB(path, issuer)
	if err != nil {
		return nil, err
	}
	res := &RevokeResult{DB: path, Serial: serial.String(), Reason: o.Reason}
	if e := db.find(serial); e != nil {
		res.Reason, res.RevokedAt, res.Count = e.Reason, e.RevokedAt.Format(time.RFC3339), len(db.Revoked)
		if e.Reason != o.Reason {
			res.Warnings = []string{fmt.Sprintf("serial %s is already revoked with reason %s; the database is append-only, so the reason is unchanged", e.Serial, e.Reason)}
		}
		return res, nil
	}
	at := now().UTC().Truncate(time.Second)
	db.Revoked = append(db.Revoked, crlEntry{Serial: serial.String(), RevokedAt: at, Reason: o.Reason, Subject: subject})
	if res.Changed, err = writeIfChanged(path, db.bytes(), 0o644); err != nil {
		return nil, err
	}
	res.RevokedAt, res.Count = at.Format(time.RFC3339), len(db.Revoked)
	return res, nil
}

// revokeTarget resolves --cert or --serial to the serial to revoke, checking
// that a --cert was issued by issuer.
func revokeTarget(o RevokeOptions, issuer *x509.Certificate) (*big.Int, string, error) {
	if (o.Serial == "") == (o.CertPath == "") {
		return nil, "", errors.New("give exactly one of --serial or --cert")
	}
	if o.CertPath == "" {
		n, err := ParseSerial(o.Serial)
		return n, "", err
	}
	c, err := readCert(o.CertPath)
	if err != nil {
		return nil, "", err
	}
	if c.Equal(issuer) {
		return nil, "", errors.New("a CA cannot revoke itself; revoke it in its parent's database")
	}
	if !bytes.Equal(c.RawIssuer, issuer.RawSubject) || c.CheckSignatureFrom(issuer) != nil {
		return nil, "", fmt.Errorf("%s was not issued by %s; refusing to revoke a certificate of another issuer", o.CertPath, issuer.Subject)
	}
	return c.SerialNumber, c.Subject.String(), nil
}

func reasonList() []string {
	out := make([]string, 0, len(crlReasons))
	for n := range crlReasons {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// ---- crl create ----

// CRLOptions are the crl create inputs.
type CRLOptions struct {
	IssuerCert  string // for the default database path
	DB          string
	PEMOut      string
	DEROut      string
	NextUpdate  time.Duration
	RenewBefore time.Duration
}

// CRLResult is the JSON output of crl create.
type CRLResult struct {
	Changed    bool   `json:"changed"`
	CRL        string `json:"crl,omitempty"`
	CRLDER     string `json:"crl_der,omitempty"`
	DB         string `json:"db"`
	Issuer     string `json:"issuer"`
	Number     string `json:"crl_number"`
	ThisUpdate string `json:"this_update"`
	NextUpdate string `json:"next_update"`
	Count      int    `json:"revoked_count"`
}

// CreateCRL signs a CRL of every serial in the issuer's database. An existing
// CRL output that is signed by this issuer, carries the database's latest CRL
// number and revoked set, and is not within RenewBefore of its nextUpdate is
// kept untouched.
func CreateCRL(issuer *x509.Certificate, key crypto.Signer, o CRLOptions) (*CRLResult, error) {
	if err := checkCRLInputs(issuer, key, o); err != nil {
		return nil, err
	}
	path := o.DB
	if path == "" {
		path = DefaultCRLDB(o.IssuerCert)
	}
	unlock, err := lockCRLDB(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	db, err := loadCRLDB(path, issuer)
	if err != nil {
		return nil, err
	}
	res := &CRLResult{CRL: o.PEMOut, CRLDER: o.DEROut, DB: path, Issuer: issuer.Subject.String(), Count: len(db.Revoked)}

	old, oldNumber := existingCRL(o, issuer)
	if old != nil && oldNumber == db.Number && sameRevokedSet(old, db) && !crlDue(old, issuer, o.RenewBefore) {
		// Rewriting the same DER also restores a missing or edited second output.
		if res.Changed, err = writeCRL(o, old.Raw); err != nil {
			return nil, err
		}
		return fillCRL(res, old), nil
	}

	db.Number = max(db.Number, oldNumber) + 1
	tpl, err := crlTemplate(db, issuer, o.NextUpdate)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, issuer, key)
	if err != nil {
		return nil, fmt.Errorf("signing the CRL: %w", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, err
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("self-check: %w", err)
	}
	// The number is stored before the CRL is written, so a run that stops in
	// between skips a number instead of reusing it for different content.
	if _, err := writeIfChanged(path, db.bytes(), 0o644); err != nil {
		return nil, err
	}
	if _, err := writeCRL(o, der); err != nil {
		return nil, err
	}
	res.Changed = true
	return fillCRL(res, crl), nil
}

func checkCRLInputs(issuer *x509.Certificate, key crypto.Signer, o CRLOptions) error {
	switch {
	case o.PEMOut == "" && o.DEROut == "":
		return errors.New("give --crl-out, --crl-der-out or both")
	case o.NextUpdate <= 0 || o.RenewBefore < 0 || o.RenewBefore >= o.NextUpdate:
		return errors.New("--renew-before must be shorter than --next-update")
	case !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0:
		return errors.New("the issuer certificate is not a CA with the cRLSign key usage")
	case len(issuer.SubjectKeyId) == 0:
		return errors.New("the issuer certificate has no subject key identifier, which the CRL's authority key identifier needs")
	case !keyMatches(key, issuer):
		return errors.New("the issuer key does not match the issuer certificate")
	}
	return nil
}

// crlTemplate is the next CRL of db: thisUpdate now, nextUpdate validity later
// (capped at the issuer's expiry), and every revoked serial.
func crlTemplate(db *crlDB, issuer *x509.Certificate, validity time.Duration) (*x509.RevocationList, error) {
	this := now().UTC().Truncate(time.Second)
	next := this.Add(validity)
	if next.After(issuer.NotAfter) {
		next = issuer.NotAfter
	}
	if !next.After(this) {
		return nil, errors.New("the issuer certificate has expired")
	}
	tpl := &x509.RevocationList{Number: big.NewInt(db.Number), ThisUpdate: this, NextUpdate: next}
	for _, e := range db.Revoked {
		n, ok := new(big.Int).SetString(e.Serial, 10)
		if !ok {
			return nil, fmt.Errorf("revocation database: bad serial %q", e.Serial)
		}
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: n, RevocationTime: e.RevokedAt, ReasonCode: crlReasons[e.Reason]})
	}
	return tpl, nil
}

// crlDue reports whether an existing CRL must be re-signed: it has expired, or
// its nextUpdate is within renew. A CRL already capped at the issuer's expiry
// cannot get a later nextUpdate, so it is kept while current instead of being
// re-signed on every run.
func crlDue(old *x509.RevocationList, issuer *x509.Certificate, renew time.Duration) bool {
	switch {
	case !now().Before(old.NextUpdate):
		return true
	case !old.NextUpdate.Before(issuer.NotAfter):
		return false
	}
	return !now().Add(renew).Before(old.NextUpdate)
}

func fillCRL(res *CRLResult, crl *x509.RevocationList) *CRLResult {
	res.Number = crl.Number.String()
	res.ThisUpdate = crl.ThisUpdate.UTC().Format(time.RFC3339)
	res.NextUpdate = crl.NextUpdate.UTC().Format(time.RFC3339)
	res.Count = len(crl.RevokedCertificateEntries)
	return res
}

func crlPEM(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}) }

func writeCRL(o CRLOptions, der []byte) (bool, error) {
	return writeAll(outFile{o.PEMOut, crlPEM(der), 0o644}, outFile{o.DEROut, der, 0o644})
}

// existingCRL returns the CRL already at an output path when it is signed by
// issuer, with its number (0 when there is none).
func existingCRL(o CRLOptions, issuer *x509.Certificate) (*x509.RevocationList, int64) {
	for _, p := range []string{o.PEMOut, o.DEROut} {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the operator names every output file
		if err != nil {
			continue
		}
		crl, err := ParseCRL(b)
		if err != nil || crl.CheckSignatureFrom(issuer) != nil || crl.Number == nil || !crl.Number.IsInt64() {
			continue
		}
		return crl, crl.Number.Int64()
	}
	return nil, 0
}

func sameRevokedSet(crl *x509.RevocationList, db *crlDB) bool {
	if len(crl.RevokedCertificateEntries) != len(db.Revoked) {
		return false
	}
	in := make(map[string]bool, len(db.Revoked))
	for _, e := range db.Revoked {
		in[e.Serial] = true
	}
	for _, e := range crl.RevokedCertificateEntries {
		if !in[e.SerialNumber.String()] {
			return false
		}
	}
	return true
}

// ParseCRL decodes a CRL in PEM ("X509 CRL") or DER.
func ParseCRL(b []byte) (*x509.RevocationList, error) {
	if blk, _ := pem.Decode(b); blk != nil {
		if blk.Type != "X509 CRL" {
			return nil, fmt.Errorf("PEM block %q is not an X509 CRL", blk.Type)
		}
		b = blk.Bytes
	}
	return x509.ParseRevocationList(b)
}

// ---- revocation checks for certificate verify ----

// checkCRLs checks every certificate of chain (leaf first, root last) except
// the root against the CRLs. Each CRL must be signed by a certificate in the
// chain and be current; a CRL from any other issuer is an error, so a wrong
// file never passes silently. Like OpenSSL's -crl_check_all, every CA that
// issued a certificate in the chain must have a CRL: a missing one fails, so
// a revoked intermediate cannot pass because its CRL was left out. It returns
// the subjects checked.
func checkCRLs(chain []*x509.Certificate, crls []*x509.RevocationList) ([]string, error) {
	byIssuer := map[int][]*x509.RevocationList{} // index in chain of the CRL's issuer
	for _, crl := range crls {
		i, err := crlIssuerIndex(chain, crl)
		if err != nil {
			return nil, err
		}
		byIssuer[i] = append(byIssuer[i], crl)
	}
	var checked []string
	for i, c := range chain[:len(chain)-1] {
		list := byIssuer[i+1]
		if len(list) == 0 {
			return checked, fmt.Errorf("no CRL given for %q, which issued %q; pass the CRL of every CA in the chain", chain[i+1].Subject, c.Subject)
		}
		if err := notRevoked(c, list); err != nil {
			return checked, err
		}
		checked = append(checked, c.Subject.String())
	}
	return checked, nil
}

// crlIssuerIndex finds the CA in chain that signed crl and checks the CRL is current.
func crlIssuerIndex(chain []*x509.Certificate, crl *x509.RevocationList) (int, error) {
	i := slices.IndexFunc(chain, func(c *x509.Certificate) bool { return bytes.Equal(c.RawSubject, crl.RawIssuer) })
	if i < 0 {
		return 0, fmt.Errorf("CRL issued by %q is not from any CA in this chain", crl.Issuer)
	}
	issuer := chain[i]
	if err := fullCRL(crl); err != nil {
		return 0, err
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return 0, fmt.Errorf("CRL of %q is not signed by that CA: %w", crl.Issuer, err)
	}
	if len(crl.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
		return 0, fmt.Errorf("CRL of %q has an authority key identifier that does not match the CA", crl.Issuer)
	}
	switch t := now(); {
	case t.Before(crl.ThisUpdate):
		return 0, fmt.Errorf("CRL of %q is not valid until %s", crl.Issuer, crl.ThisUpdate.UTC().Format(time.RFC3339))
	case crl.NextUpdate.IsZero() || !t.Before(crl.NextUpdate):
		return 0, fmt.Errorf("CRL of %q expired at %s; publish a new one", crl.Issuer, crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	return i, nil
}

// fullCRL rejects a CRL that Go parses but smallca cannot read in full: one
// with a critical extension other than the authority key identifier and the
// CRL number (a delta CRL, or an issuing distribution point that limits its
// scope), or an entry with a critical extension. Treating such a CRL as
// complete could pass a certificate revoked elsewhere.
func fullCRL(crl *x509.RevocationList) error {
	for _, e := range crl.Extensions {
		if e.Critical && !e.Id.Equal(oidAuthorityKeyID) && !e.Id.Equal(oidCRLNumber) {
			return fmt.Errorf("CRL of %q has critical extension %s, which smallca does not process (delta or partial CRL)", crl.Issuer, e.Id)
		}
	}
	for _, rc := range crl.RevokedCertificateEntries {
		for _, e := range rc.Extensions {
			if e.Critical {
				return fmt.Errorf("CRL of %q has an entry with critical extension %s, which smallca does not process", crl.Issuer, e.Id)
			}
		}
	}
	return nil
}

var (
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
)

// notRevoked reports an error when one of the CRLs lists c.
func notRevoked(c *x509.Certificate, crls []*x509.RevocationList) error {
	for _, crl := range crls {
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(c.SerialNumber) == 0 {
				return fmt.Errorf("certificate %q (serial %s) was revoked at %s: %s",
					c.Subject, c.SerialNumber, e.RevocationTime.UTC().Format(time.RFC3339), crlReasonName(e.ReasonCode))
			}
		}
	}
	return nil
}

// ---- inspect ----

// CRLView is the inspect output for a CRL.
type CRLView struct {
	Issuer         string         `json:"issuer"`
	Number         string         `json:"crl_number"`
	ThisUpdate     string         `json:"this_update"`
	NextUpdate     string         `json:"next_update"`
	Expired        bool           `json:"expired"`
	Signature      string         `json:"signature_algorithm"`
	AuthorityKeyID string         `json:"authority_key_id,omitempty"`
	Revoked        []RevokedEntry `json:"revoked"`
}

// RevokedEntry is one revoked certificate in a CRL.
type RevokedEntry struct {
	Serial    string `json:"serial"`
	RevokedAt string `json:"revoked_at"`
	Reason    string `json:"reason"`
}

func viewCRL(crl *x509.RevocationList) *CRLView {
	v := &CRLView{
		Issuer:         crl.Issuer.String(),
		ThisUpdate:     crl.ThisUpdate.UTC().Format(time.RFC3339),
		NextUpdate:     crl.NextUpdate.UTC().Format(time.RFC3339),
		Expired:        !now().Before(crl.NextUpdate),
		Signature:      crl.SignatureAlgorithm.String(),
		AuthorityKeyID: colonHex(crl.AuthorityKeyId),
		Revoked:        []RevokedEntry{},
	}
	if crl.Number != nil {
		v.Number = crl.Number.String()
	}
	for _, e := range crl.RevokedCertificateEntries {
		v.Revoked = append(v.Revoked, RevokedEntry{Serial: colonHex(e.SerialNumber.Bytes()),
			RevokedAt: e.RevocationTime.UTC().Format(time.RFC3339), Reason: crlReasonName(e.ReasonCode)})
	}
	return v
}
