package smallca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// crlPKI is a root, an intermediate and two leaves for the CRL tests.
type crlPKI struct {
	dir, work              string
	intCrt, intKey, intFul string
	leaf, other            string // leaf certificates (fullchain PEM: leaf then intermediate)
}

func newCRLPKI(t *testing.T, rootArgs ...string) crlPKI {
	t.Helper()
	p := crlPKI{dir: initRoot(t, rootArgs...), work: t.TempDir()}
	p.intCrt, p.intKey = filepath.Join(p.work, "int.crt"), filepath.Join(p.work, "int.key")
	p.intFul = filepath.Join(p.work, "int-full.pem")
	mustRun(t, testPass, "intermediate", "create", "--root-dir", p.dir, "--subject", "CN=CRL Issuing CA",
		"--cert-out", p.intCrt, "--key-out", p.intKey, "--fullchain-out", p.intFul,
		"--crl-url", "http://pki.example.test/root.crl", "--password-stdin")
	for _, name := range []string{"leaf", "other"} {
		mustRun(t, "", "leaf", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey,
			"--subject", name+".example.test", "--crl-url", "http://pki.example.test/int.crl",
			"--cert-out", filepath.Join(p.work, name+".crt"), "--key-out", filepath.Join(p.work, name+".key"),
			"--fullchain-out", filepath.Join(p.work, name+"-full.pem"))
	}
	p.leaf, p.other = filepath.Join(p.work, "leaf-full.pem"), filepath.Join(p.work, "other-full.pem")
	return p
}

func (p crlPKI) intCRL(t *testing.T, extra ...string) map[string]any {
	t.Helper()
	return mustRun(t, "", append([]string{"crl", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey,
		"--crl-out", filepath.Join(p.work, "int.crl.pem"), "--crl-der-out", filepath.Join(p.work, "int.crl")}, extra...)...)
}

func (p crlPKI) verify(t *testing.T, cert string, crls ...string) (int, map[string]any) {
	t.Helper()
	args := []string{"certificate", "verify", "--roots", filepath.Join(p.dir, "root.crt"), "--cert", cert}
	for _, c := range crls {
		args = append(args, "--crl", c)
	}
	rc, m, _ := run(t, "", args...)
	return rc, m
}

func TestCRLRevokeAndCreate(t *testing.T) {
	p := newCRLPKI(t)
	revoke := []string{"crl", "revoke", "--issuer-cert", p.intCrt, "--cert", filepath.Join(p.work, "leaf.crt"), "--reason", "keyCompromise"}

	// An empty database gives a valid CRL number 1, and re-runs keep it.
	m := p.intCRL(t)
	if m["changed"] != true || m["crl_number"] != "1" || m["revoked_count"] != float64(0) {
		t.Fatalf("first CRL %v", m)
	}
	before, _ := os.ReadFile(filepath.Join(p.work, "int.crl"))
	if m = p.intCRL(t); m["changed"] != false || m["crl_number"] != "1" {
		t.Fatalf("CRL re-run %v", m)
	}
	if after, _ := os.ReadFile(filepath.Join(p.work, "int.crl")); !bytes.Equal(before, after) {
		t.Fatal("CRL rewritten without a change")
	}

	if m = mustRun(t, "", revoke...); m["changed"] != true || m["revoked_count"] != float64(1) || m["db"] != filepath.Join(p.work, "int.crl-db.json") {
		t.Fatalf("revoke %v", m)
	}
	// Append-only: the same serial again is no change, and a new reason is not applied.
	if m = mustRun(t, "", revoke...); m["changed"] != false {
		t.Fatalf("revoke re-run %v", m)
	}
	other := append(append([]string{}, revoke[:len(revoke)-1]...), "superseded")
	if m = mustRun(t, "", other...); m["changed"] != false || m["reason"] != "keyCompromise" || m["warnings"] == nil {
		t.Fatalf("revoke with another reason %v", m)
	}

	// The new revocation re-signs with the next number; then it is stable again.
	if m = p.intCRL(t); m["changed"] != true || m["crl_number"] != "2" || m["revoked_count"] != float64(1) {
		t.Fatalf("CRL after revoke %v", m)
	}
	if m = p.intCRL(t); m["changed"] != false {
		t.Fatalf("CRL re-run after revoke %v", m)
	}

}

// TestCRLContentAndRenewal checks the signed CRL itself, its renewal inside
// --renew-before, and that a lost output is restored without a new number.
func TestCRLContentAndRenewal(t *testing.T) {
	p := newCRLPKI(t)
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--cert", filepath.Join(p.work, "leaf.crt"), "--reason", "keyCompromise")
	if m := p.intCRL(t); m["crl_number"] != "1" {
		t.Fatalf("first CRL %v", m)
	}
	// The CRL is well formed: matching AKI, the revoked serial, the reason, PEM equals DER.
	der, _ := os.ReadFile(filepath.Join(p.work, "int.crl"))
	pemBytes, _ := os.ReadFile(filepath.Join(p.work, "int.crl.pem"))
	crl, err := ParseCRL(der)
	if err != nil {
		t.Fatal(err)
	}
	if fromPEM, _ := ParseCRL(pemBytes); fromPEM == nil || !bytes.Equal(fromPEM.Raw, crl.Raw) {
		t.Fatal("PEM and DER outputs differ")
	}
	issuer := readTestCert(t, p.intCrt)
	leaf := readTestCert(t, filepath.Join(p.work, "leaf.crt"))
	if !bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) || crl.CheckSignatureFrom(issuer) != nil {
		t.Fatal("CRL AKI or signature does not match the issuer")
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 ||
		crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Fatalf("revoked entries %+v", crl.RevokedCertificateEntries)
	}
	if want := time.Now().Add(7 * 24 * time.Hour); crl.NextUpdate.Sub(want).Abs() > time.Minute {
		t.Fatalf("nextUpdate %v, want about %v", crl.NextUpdate, want)
	}

	// Inside --renew-before of nextUpdate it re-signs with a higher number.
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(6 * 24 * time.Hour) }
	if m := p.intCRL(t); m["changed"] != true || m["crl_number"] != "2" {
		t.Fatalf("CRL renewal %v", m)
	}
	now = time.Now

	// A CRL capped at an issuer expiring within --renew-before is kept, not re-signed every run.
	short := newCRLPKI(t)
	mustRun(t, testPass, "intermediate", "create", "--root-dir", short.dir, "--subject", "CN=Short CA",
		"--cert-out", filepath.Join(short.work, "short.crt"), "--key-out", filepath.Join(short.work, "short.key"),
		"--not-after", "1d", "--password-stdin")
	shortCA := []string{"--issuer-cert", filepath.Join(short.work, "short.crt"), "--issuer-key", filepath.Join(short.work, "short.key")}
	shortCRL := append([]string{"crl", "create", "--crl-out", filepath.Join(short.work, "short.crl.pem")}, shortCA...)
	mustRun(t, "", shortCRL...)
	if m := mustRun(t, "", shortCRL...); m["changed"] != false || m["crl_number"] != "1" {
		t.Fatalf("CRL capped at the issuer's expiry re-signed: %v", m)
	}

	// A deleted output comes back with the same CRL, not a new number.
	os.Remove(filepath.Join(p.work, "int.crl.pem"))
	if m := p.intCRL(t); m["changed"] != true || m["crl_number"] != "2" {
		t.Fatalf("restored output %v", m)
	}
}

func TestCRLVerify(t *testing.T) {
	p := newCRLPKI(t)
	crlFile := filepath.Join(p.work, "int.crl.pem")
	rootCRL := filepath.Join(p.work, "root.crl")
	rootCRLCmd := []string{"crl", "create", "--root-dir", p.dir, "--crl-der-out", rootCRL, "--next-update", "30d", "--renew-before", "10d", "--password-stdin"}
	p.intCRL(t)
	mustRun(t, testPass, rootCRLCmd...)
	if rc, m := p.verify(t, p.leaf, crlFile, rootCRL); rc != 0 || fmt.Sprint(m["crl_checked"]) != "[CN=leaf.example.test CN=CRL Issuing CA]" {
		t.Fatalf("unrevoked leaf rc=%d %v", rc, m)
	}
	// Every CA in the chain needs its CRL: leaving the root's out fails.
	if rc, m := p.verify(t, p.leaf, crlFile); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "no CRL given") {
		t.Fatalf("missing root CRL rc=%d %v", rc, m)
	}
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--cert", filepath.Join(p.work, "leaf.crt"), "--reason", "superseded")
	p.intCRL(t)
	if rc, m := p.verify(t, p.leaf, crlFile, rootCRL); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "revoked") {
		t.Fatalf("revoked leaf rc=%d %v", rc, m)
	}
	if rc, _ := p.verify(t, p.other, crlFile, rootCRL); rc != 0 {
		t.Fatalf("other leaf rc=%d", rc)
	}

	// The root's CRL revokes the intermediate, and with it every leaf.
	mustRun(t, "", "crl", "revoke", "--root-dir", p.dir, "--cert", p.intCrt, "--reason", "cACompromise")
	mustRun(t, testPass, rootCRLCmd...)
	if rc, m := p.verify(t, p.other, crlFile, rootCRL); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "CRL Issuing CA") {
		t.Fatalf("leaf under a revoked intermediate rc=%d %v", rc, m)
	}

}

// TestCRLVerifyBadCRLs: a CRL from another hierarchy, an expired CRL and a CRL
// with a forged signature all fail verification.
func TestCRLVerifyBadCRLs(t *testing.T) {
	p := newCRLPKI(t)
	crlFile := filepath.Join(p.work, "int.crl.pem")
	rootCRL := filepath.Join(p.work, "root.crl")
	p.intCRL(t)
	mustRun(t, testPass, "crl", "create", "--root-dir", p.dir, "--crl-der-out", rootCRL, "--next-update", "30d", "--renew-before", "10d", "--password-stdin")
	q := newCRLPKI(t)
	q.intCRL(t)
	if rc, m := p.verify(t, p.other, filepath.Join(q.work, "int.crl.pem"), rootCRL); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "not signed") {
		t.Fatalf("CRL with the same issuer name but another key rc=%d %v", rc, m)
	}
	r := newCRLPKI(t, "--subject", "CN=Other Root")
	mustRun(t, testPass, "crl", "create", "--root-dir", r.dir, "--crl-out", filepath.Join(r.work, "root.crl.pem"), "--password-stdin")
	if rc, m := p.verify(t, p.other, filepath.Join(r.work, "root.crl.pem")); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "not from any CA") {
		t.Fatalf("foreign CRL rc=%d %v", rc, m)
	}
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if rc, m := p.verify(t, p.other, crlFile, rootCRL); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "expired") {
		t.Fatalf("expired CRL rc=%d %v", rc, m)
	}
	now = time.Now
	if rc, _, _ := run(t, "", "certificate", "verify", "--cert", p.other, "--min-remaining", "1d", "--crl", crlFile); rc != ExitUsage {
		t.Fatalf("--crl without --roots rc=%d", rc)
	}
}

func TestCRLRevokeErrors(t *testing.T) {
	p := newCRLPKI(t)
	q := newCRLPKI(t)
	base := []string{"crl", "revoke", "--issuer-cert", p.intCrt, "--reason", "superseded"}
	for name, extra := range map[string][]string{
		"foreign certificate": {"--cert", filepath.Join(q.work, "leaf.crt")},
		"self":                {"--cert", p.intCrt},
		"bad serial":          {"--serial", "zz"},
		"zero serial":         {"--serial", "0"},
	} {
		if rc, _, _ := run(t, "", append(base, extra...)...); rc != ExitError {
			t.Errorf("%s: rc=%d, want %d", name, rc, ExitError)
		}
	}
	if rc, _, _ := run(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "1", "--reason", "certificateHold"); rc != ExitError {
		t.Errorf("certificateHold rc=%d", rc)
	}
	for _, args := range [][]string{
		{"crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "1"},
		{"crl", "revoke", "--issuer-cert", p.intCrt, "--root-dir", p.dir, "--serial", "1", "--reason", "superseded"},
		{"crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "1", "--cert", p.intCrt, "--reason", "superseded"},
		{"crl", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey},
		{"crl", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey, "--crl-out", "x", "--next-update", "bogus"},
		{"leaf", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey, "--subject", "x.example.test",
			"--cert-out", "x", "--key-out", "y", "--crl-url", "ftp://pki.example.test/x.crl"},
	} {
		if rc, _, _ := run(t, "", args...); rc != ExitUsage {
			t.Errorf("%v rc=%d, want usage", args, rc)
		}
	}
	// --renew-before must be shorter than --next-update.
	if rc, _, _ := run(t, "", "crl", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey,
		"--crl-out", filepath.Join(p.work, "c.pem"), "--next-update", "1d", "--renew-before", "2d"); rc != ExitError {
		t.Errorf("renew-before >= next-update rc=%d", rc)
	}
	// A database written for another issuer is refused.
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "7", "--reason", "superseded")
	if rc, _, _ := run(t, "", "crl", "revoke", "--issuer-cert", q.intCrt, "--db", filepath.Join(p.work, "int.crl-db.json"),
		"--serial", "8", "--reason", "superseded"); rc != ExitError {
		t.Errorf("foreign database rc=%d", rc)
	}

}

// TestCRLLock: another run holding the database lock blocks a revoke until it times out.
// TestCRLPartialRejected: a delta CRL (critical deltaCRLIndicator) is not read as a full CRL.
func TestCRLPartialRejected(t *testing.T) {
	p := newCRLPKI(t)
	issuer := readTestCert(t, p.intCrt)
	key, err := readKey(p.intKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	delta, _ := asn1.Marshal(1)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: time.Now(),
		NextUpdate:      time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: delta}}}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	deltaFile := filepath.Join(p.work, "delta.crl")
	os.WriteFile(deltaFile, der, 0o644)
	rootCRL := filepath.Join(p.work, "root.crl")
	mustRun(t, testPass, "crl", "create", "--root-dir", p.dir, "--crl-der-out", rootCRL, "--password-stdin")
	if rc, m := p.verify(t, p.leaf, deltaFile, rootCRL); rc != ExitInvalid || !strings.Contains(fmt.Sprint(m["error"]), "critical extension") {
		t.Fatalf("delta CRL rc=%d %v", rc, m)
	}
}

func TestCRLLock(t *testing.T) {
	p := newCRLPKI(t)
	defer func(d time.Duration) { lockTimeout = d }(lockTimeout)
	lockTimeout = 300 * time.Millisecond
	lock := filepath.Join(p.work, "int.crl-db.json.lock")
	os.WriteFile(lock, nil, 0o600)
	if rc, _, stderr := run(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "9", "--reason", "superseded"); rc != ExitError || !strings.Contains(stderr, "locked") {
		t.Errorf("locked database rc=%d %s", rc, stderr)
	}
	// A lock older than lockStale was left by a killed run and is broken.
	old := time.Now().Add(-time.Hour)
	os.Chtimes(lock, old, old)
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "9", "--reason", "superseded")
	if _, err := os.Stat(lock); err == nil {
		t.Error("lock left behind after a run")
	}

	for in, want := range map[string]string{"1234": "1234", "0x4d2": "1234", "04:d2": "1234"} {
		if n, err := ParseSerial(in); err != nil || n.String() != want {
			t.Errorf("ParseSerial(%q) = %v, %v", in, n, err)
		}
	}
}

func TestCRLURLsAndInspect(t *testing.T) {
	p := newCRLPKI(t)
	leaf := readTestCert(t, filepath.Join(p.work, "leaf.crt"))
	if fmt.Sprint(leaf.CRLDistributionPoints) != "[http://pki.example.test/int.crl]" {
		t.Fatalf("leaf CDP %v", leaf.CRLDistributionPoints)
	}
	if fmt.Sprint(readTestCert(t, p.intCrt).CRLDistributionPoints) != "[http://pki.example.test/root.crl]" {
		t.Fatal("intermediate CDP missing")
	}
	// A changed URL re-issues a leaf, and is a mismatch for an existing intermediate.
	args := []string{"leaf", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey, "--subject", "leaf.example.test",
		"--cert-out", filepath.Join(p.work, "leaf.crt"), "--key-out", filepath.Join(p.work, "leaf.key"), "--crl-url", "https://pki.example.test/v2.crl"}
	if m := mustRun(t, "", args...); m["changed"] != true {
		t.Fatal("leaf not re-issued for a new CRL URL")
	}
	if rc, _, _ := run(t, testPass, "intermediate", "create", "--root-dir", p.dir, "--subject", "CN=CRL Issuing CA",
		"--cert-out", p.intCrt, "--key-out", p.intKey, "--crl-url", "http://pki.example.test/other.crl", "--password-stdin"); rc != ExitError {
		t.Fatalf("intermediate with another CRL URL rc=%d", rc)
	}
	// Leaving --crl-url out keeps the URLs, also on a forced re-issue.
	keep := []string{"leaf", "create", "--issuer-cert", p.intCrt, "--issuer-key", p.intKey, "--subject", "leaf.example.test",
		"--cert-out", filepath.Join(p.work, "leaf.crt"), "--key-out", filepath.Join(p.work, "leaf.key")}
	if m := mustRun(t, "", keep...); m["changed"] != false {
		t.Fatal("leaf re-issued when --crl-url was left out")
	}
	mustRun(t, "", append(keep, "--force")...)
	if got := readTestCert(t, filepath.Join(p.work, "leaf.crt")).CRLDistributionPoints; fmt.Sprint(got) != "[https://pki.example.test/v2.crl]" {
		t.Fatalf("forced re-issue dropped the CRL URL: %v", got)
	}

}

func TestCRLInspect(t *testing.T) {
	p := newCRLPKI(t)
	m := mustRun(t, "", "certificate", "inspect", "--file", p.intCrt, "--json")
	if c := m["certificates"].([]any)[0].(map[string]any); fmt.Sprint(c["crl_urls"]) != "[http://pki.example.test/root.crl]" {
		t.Fatalf("inspect CDP %v", c)
	}
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--serial", "04:d2", "--reason", "superseded")
	p.intCRL(t)
	for _, f := range []string{"int.crl", "int.crl.pem"} {
		m = mustRun(t, "", "certificate", "inspect", "--file", filepath.Join(p.work, f), "--json")
		c, _ := m["crl"].(map[string]any)
		if c == nil || c["issuer"] != "CN=CRL Issuing CA" || c["crl_number"] != "1" || c["expired"] != false {
			t.Fatalf("inspect %s: %v", f, m)
		}
		if e := c["revoked"].([]any)[0].(map[string]any); e["serial"] != "04:d2" || e["reason"] != "superseded" {
			t.Fatalf("inspect %s entry: %v", f, e)
		}
	}
	var text bytes.Buffer
	if rc := Run([]string{"certificate", "inspect", "--file", filepath.Join(p.work, "int.crl.pem")}, nil, &text, io.Discard); rc != 0 ||
		!strings.Contains(text.String(), "Certificate revocation list") || !strings.Contains(text.String(), "04:d2") {
		t.Fatalf("inspect text rc=%d:\n%s", rc, text.String())
	}
}

func TestCRLMLDSA(t *testing.T) {
	dir := initRoot(t, "--kty", "AKP", "--alg", "ML-DSA-65")
	work := t.TempDir()
	rc, m, stderr := run(t, testPass, "crl", "create", "--root-dir", dir, "--crl-out", filepath.Join(work, "root.crl.pem"), "--password-stdin")
	if rc != 0 {
		t.Fatalf("ML-DSA root CRL rc=%d %s", rc, stderr)
	}
	b, _ := os.ReadFile(filepath.Join(work, "root.crl.pem"))
	crl, err := ParseCRL(b)
	if err != nil || crl.CheckSignatureFrom(readTestCert(t, filepath.Join(dir, "root.crt"))) != nil {
		t.Fatalf("ML-DSA CRL %v %v", m, err)
	}
}

// TestCRLOpenSSL checks OpenSSL accepts the CRL and rejects a revoked leaf.
func TestCRLOpenSSL(t *testing.T) {
	needOpenSSL(t)
	p := newCRLPKI(t)
	mustRun(t, "", "crl", "revoke", "--issuer-cert", p.intCrt, "--cert", filepath.Join(p.work, "leaf.crt"), "--reason", "keyCompromise")
	p.intCRL(t)
	rootCRL := filepath.Join(p.work, "root.crl.pem")
	mustRun(t, testPass, "crl", "create", "--root-dir", p.dir, "--crl-out", rootCRL, "--password-stdin")
	crlFile := filepath.Join(p.work, "int.crl.pem")
	if out := openssl(t, "crl", "-in", crlFile, "-CAfile", p.intCrt, "-noout"); !strings.Contains(out, "verify OK") {
		t.Fatalf("openssl crl: %s", out)
	}
	both := filepath.Join(p.work, "crls.pem")
	a, _ := os.ReadFile(crlFile)
	r, _ := os.ReadFile(rootCRL)
	os.WriteFile(both, append(a, r...), 0o644)
	root := filepath.Join(p.dir, "root.crt")
	openssl(t, "verify", "-crl_check_all", "-CRLfile", both, "-CAfile", root, "-untrusted", p.intCrt, filepath.Join(p.work, "other.crt"))
	out, err := runOpenSSL("verify", "-crl_check_all", "-CRLfile", both, "-CAfile", root, "-untrusted", p.intCrt, filepath.Join(p.work, "leaf.crt"))
	if err == nil || !strings.Contains(out, "revoked") {
		t.Fatalf("openssl accepted a revoked leaf: %v\n%s", err, out)
	}
}

func runOpenSSL(args ...string) (string, error) {
	out, err := exec.Command("openssl", args...).CombinedOutput()
	return string(out), err
}
