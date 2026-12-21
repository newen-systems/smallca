package smallca

import (
	"crypto"
	"crypto/x509"
	"flag"
	"os"
	"strings"
)

var crlRevoke = &command{
	name:     "crl revoke",
	summary:  "record a certificate as revoked in the issuer's revocation database",
	synopsis: "smallca crl revoke (--root-dir DIR | --issuer-cert FILE) (--serial N | --cert FILE) --reason REASON [flags]",
	desc: `Records a certificate issued by the root in --root-dir, or by the CA in
--issuer-cert, as revoked. Nothing is signed and no key is read: run
crl create afterwards to publish a new CRL.

The revocation database is a JSON file beside the issuer certificate
(ca/root.crt keeps ca/root.crl-db.json), or --db. It is append-only: revoking
a serial that is already recorded reports changed:false and keeps the first
reason. A database written for another issuer is refused.

--cert revokes that certificate after checking the issuer signed it; a
certificate of another issuer is refused. --serial reads bare digits as
decimal, as in smallca's JSON output. Write hex with colons, as certificate
inspect prints it, or with 0x: openssl x509 -serial prints hex without
either, so add 0x to its value.

Reasons (RFC 5280): ` + strings.Join(reasonList(), ", ") + `.`,
	examples: `  # Revoke a compromised intermediate in the root's database
  smallca crl revoke --root-dir ./ca --cert k8s/issuing.crt --reason keyCompromise

  # Revoke a leaf of an intermediate by serial
  smallca crl revoke --issuer-cert k8s/issuing.crt --serial 3d:5e:90:12 --reason superseded`,
	output: `{"schema_version":1,"changed":true,"db":"ca/root.crl-db.json","serial":"8216...",
 "reason":"keyCompromise","revoked_at":"...","revoked_count":1}`,
	setup: func(fs *flag.FlagSet) func(*env) int {
		dir := fs.String(flagRootDir, "", "root `dir`ectory: revoke a certificate the root issued")
		issuerCert := fs.String(flagIssuerCert, "", "CA certificate `file` that issued the certificate, instead of --root-dir")
		db := fs.String("db", "", "revocation database `file` (default: beside the issuer certificate)")
		serial := fs.String("serial", "", "serial `number` to revoke: bare digits are decimal; hex needs colons or 0x")
		cert := fs.String("cert", "", "certificate `file` to revoke, instead of --serial")
		reason := fs.String("reason", "", "RFC 5280 revocation `reason`, e.g. keyCompromise, superseded")
		return func(e *env) int {
			if (*dir == "") == (*issuerCert == "") {
				return usageErr(e, "give exactly one of --root-dir or --issuer-cert")
			}
			if (*serial == "") == (*cert == "") {
				return usageErr(e, "give exactly one of --serial or --cert")
			}
			if rc := required(e, "reason", *reason); rc != cont {
				return rc
			}
			if *dir != "" {
				*issuerCert, _ = RootPaths(*dir)
			}
			res, err := Revoke(RevokeOptions{IssuerCert: *issuerCert, DB: *db, Serial: *serial, CertPath: *cert, Reason: *reason})
			if err != nil {
				return fail(e, "revoke_failed", err)
			}
			return writeJSON(e, res)
		}
	},
}

var crlCreate = &command{
	name:     "crl create",
	summary:  "sign a CRL from the issuer's revocation database",
	synopsis: "smallca crl create (--root-dir DIR | --root-cert FILE --root-key FILE | --issuer-cert FILE --issuer-key FILE) (--crl-out FILE | --crl-der-out FILE) [flags]",
	desc: `Signs an X.509 v2 CRL listing every serial in the issuer's revocation
database, with the root (--root-dir, or --root-cert and --root-key, with the
password flags) or with an intermediate whose key smallca holds in clear
(--issuer-cert and --issuer-key). An empty database gives a valid empty CRL.

The CRL carries an authority key identifier matching the issuer, a CRL
number one higher than the last one recorded in the database, thisUpdate now,
and nextUpdate --next-update later (capped at the issuer's expiry).

Idempotency: an existing CRL at --crl-out or --crl-der-out is kept when it is
signed by this issuer, carries the database's latest CRL number and the same
revoked serials, and its nextUpdate is more than --renew-before away. Run the
same command from a timer: it re-signs only when something was revoked or the
CRL is due. Clients that check revocation reject everything once a CRL has
expired, so monitor nextUpdate.`,
	examples: `  # Root CRL (revoked intermediates), PEM and DER, valid for 30 days
  smallca crl create --root-dir ./ca --crl-out pub/root.crl.pem --crl-der-out pub/root.crl \
    --next-update 30d --renew-before 10d --password-file ./root.pass

  # Intermediate CRL (revoked leaves), re-signed daily from a timer
  smallca crl create --issuer-cert k8s/issuing.crt --issuer-key k8s/issuing.key \
    --crl-der-out pub/issuing.crl --next-update 7d --renew-before 2d`,
	output: `{"schema_version":1,"changed":true,"crl_der":"pub/issuing.crl","db":"k8s/issuing.crl-db.json",
 "issuer":"CN=Example Issuing CA","crl_number":"4","this_update":"...","next_update":"...","revoked_count":1}`,
	setup: func(fs *flag.FlagSet) func(*env) int {
		issuerCert := fs.String(flagIssuerCert, "", "intermediate certificate `file`, instead of the root")
		issuerKey := fs.String(flagIssuerKey, "", "intermediate private key `file` (unencrypted), with --issuer-cert")
		db := fs.String("db", "", "revocation database `file` (default: beside the issuer certificate)")
		pemOut := fs.String("crl-out", "", "write the CRL as PEM to this `file`")
		derOut := fs.String("crl-der-out", "", "write the CRL as DER to this `file`")
		next := fs.String("next-update", "7d", "CRL validity: nextUpdate is this `duration` after thisUpdate")
		renew := fs.String("renew-before", "2d", "re-sign when nextUpdate is closer than this `duration`")
		getRoot := rootFlags(fs)
		return func(e *env) int {
			if *pemOut == "" && *derOut == "" {
				return usageErr(e, "missing required flags: --crl-out or --crl-der-out")
			}
			nextD, err := ParseDuration(*next)
			if err != nil {
				return usageErr(e, "--next-update: "+err.Error())
			}
			renewD, err := ParseDuration(*renew)
			if err != nil {
				return usageErr(e, "--renew-before: "+err.Error())
			}
			var cert *x509.Certificate
			var key crypto.Signer
			certPath := *issuerCert
			if *issuerCert != "" || *issuerKey != "" {
				if fs.Lookup(flagRootDir).Value.String() != "" || fs.Lookup("root-cert").Value.String() != "" || fs.Lookup("root-key").Value.String() != "" {
					return usageErr(e, "give the root flags or --issuer-cert and --issuer-key, not both")
				}
				if rc := required(e, flagIssuerCert, *issuerCert, flagIssuerKey, *issuerKey); rc != cont {
					return rc
				}
				if cert, err = readCert(*issuerCert); err != nil {
					return fail(e, "crl_failed", err)
				}
				if key, err = readKey(*issuerKey, nil); err != nil {
					return fail(e, "crl_failed", err)
				}
			} else {
				root, rc := getRoot(e)
				if rc != cont {
					return rc
				}
				cert, key = root.Cert, root.Key
				if certPath = fs.Lookup("root-cert").Value.String(); certPath == "" {
					certPath, _ = RootPaths(fs.Lookup(flagRootDir).Value.String())
				} else if fi, err := os.Stat(certPath); *db == "" && (err != nil || !fi.Mode().IsRegular()) {
					return usageErr(e, "--root-cert is not a regular file, so give --db for the revocation database")
				}
			}
			res, err := CreateCRL(cert, key, CRLOptions{IssuerCert: certPath, DB: *db, PEMOut: *pemOut, DEROut: *derOut,
				NextUpdate: nextD, RenewBefore: renewD})
			if err != nil {
				return fail(e, "crl_failed", err)
			}
			return writeJSON(e, res)
		}
	},
}
