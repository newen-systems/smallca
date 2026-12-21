# Changelog

All notable changes to smallca are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may break the CLI.

## [Unreleased]

### Added

- Offline revocation with CRLs, no service. `crl revoke` records a serial (by `--cert`,
  checked against the issuer, or `--serial`) with an RFC 5280 reason in an append-only
  database beside the issuer. `crl create` signs an X.509 v2 CRL with the root or an
  intermediate, PEM and/or DER, with an increasing CRL number, and re-signs only when
  the revoked set changes or `nextUpdate` is within `--renew-before`. ML-DSA issuers work.
- `--crl-url` on `intermediate create`, `intermediate sign`, `leaf create` and `leaf sign`
  adds a CRL Distribution Points extension.
- `certificate verify --crl` checks every certificate in the chain against CRLs, and
  fails on a revoked certificate or on a missing, expired, wrongly signed or foreign CRL
  (every CA in the chain needs its CRL, as with OpenSSL's `-crl_check_all`).
  `crl revoke` and `crl create` lock the database while they update it.
  `certificate inspect` shows CRL URLs and reads CRL files.
- Ansible modules `crl_revoke` and `crl`, `crl_url` on the issuing modules and `crls` on
  `verify`. `docs/howto/revocation.md` covers publishing, scheduling, monitoring and
  which clients check.

- `--permitted-ip` and `--excluded-ip` (CIDR, repeatable) on `intermediate create` and
  `intermediate sign`, in the same critical name-constraint extension as
  `--permitted-dns`. `certificate inspect` shows permitted and excluded IP ranges. The
  `intermediate` and `intermediate_sign` Ansible modules take `permitted_ip`,
  `excluded_ip` and `allow_any_ip`.
- `docs/howto/step-ca-pairing.md`: smallca as the offline root for step-ca, with a
  90-day name-constrained intermediate, matching step-ca policy, DNS-01 only, renewal
  and expiry monitoring, and a client enforcement check.

- Opt-in post-quantum signing: `--kty AKP` with `--alg ML-DSA-44|ML-DSA-65|ML-DSA-87`
  (RFC 9964 names, default `ML-DSA-65`) on `root create`, `intermediate create`,
  `leaf create` and `csr create`, and ML-DSA CSRs in `leaf sign` and `intermediate sign`. Uses Go's `crypto/mldsa`. The defaults
  (EC, RSA 3072) are unchanged. The Ansible modules take `kty: AKP` and `alg`.
  See `docs/howto/post-quantum.md` for the clients tested.
- `leaf create --force` and `leaf sign --force` re-issue a leaf now, even when the
  existing certificate is still valid and would be kept. `leaf create` keeps the key.
  The `leaf` and `leaf_sign` Ansible modules take `force: true`.
- README FAQ: Authority Key Identifier and Python 3.13 strict verification, forcing a
  re-issue, atomic writes and container mounts, and passing the password in automation.

### Changed

- `--permitted-dns` without an IP flag now also excludes every IP address (0.0.0.0/0
  and ::/0), because a DNS constraint alone let the CA issue for any IP. The JSON
  output reports `"ip_constraints_defaulted": true`. Pass `--permitted-ip` for the
  ranges you issue IP SANs in, or `--allow-any-ip` for the old behaviour.
  `--excluded-ip` with `--permitted-dns` needs one of those two, because exclusions
  alone would allow every other address. An existing
  intermediate made by an earlier smallca is kept on re-run, with a warning, and is
  never re-issued silently: move it aside (create) or delete it (sign) to re-issue.
- Building from source needs Go 1.27.1 or later (`go.mod` pins toolchain go1.27.5).

## [0.1.1] - 2026-11-18

### Fixed

- `smallca version` reports the module version and commit for binaries built with
  `go install` or `go build`, instead of `dev` and `none`.

## [0.1.0] - 2026-11-18

First public release.

### Added

- `root create`, `intermediate sign`, `intermediate create`, `leaf create` and
  `certificate verify`, with idempotent re-runs and one JSON object per run.
- Key selection with `--kty EC|RSA`, `--crv P-256|P-384` and `--size 2048|3072|4096`.
- `--not-after` accepts a duration with `d` and `y` suffixes or an RFC 3339 time.
- Password from `--password-file`, `--password-stdin` or `--password-fd`.
- `leaf sign` signs CSRs generated elsewhere; `csr create` makes a key and CSR for
  another CA.
- `certificate match` and `certificate bundle` replace
  the common openssl one-liners.
- `certificate verify --min-remaining` fails on certificates that expire too soon, and
  `--url` checks a live server.
- `--purpose server|client|both` on leaf commands, and `mtls verify` to check that a
  server and a client trust each other, offline or against a live server.
- `certificate inspect` shows certificates, chains and CSRs as text or `--json`, from a
  file, stdin, or a live TLS server with `--url`.
- `--root-cert` and `--root-key` on the signing commands read the root from any path,
  including a pipe from a secret manager, instead of `--root-dir`.
- Certificates renew 30 days before expiry, or in the last third of their lifetime if
  that is shorter.
- A subject common name that is a dotted host name is always included as a DNS SAN.
- `--dry-run` on every command: report what would change without writing.
- Ansible collection `newen_systems.smallca` with a module per command, check mode
  and secrets passed through pipes.
- `--quiet` on every command, and exit code 3 when a chain does not verify.
- `intermediate create --k8s-secret-out` writes a `kubernetes.io/tls` Secret for a
  cert-manager CA Issuer.
- `certificate convert` reads PEM, DER, PKCS#7 and PKCS#12 and writes any of them: the
  end certificate, its issuers, the full chain, the private key, one file per certificate,
  a PKCS#12 file or a Java trust store.
- Man-page style `--help` for every command; `docs/reference/cli.md` is generated from it.

[Unreleased]: https://github.com/newen-systems/smallca/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/newen-systems/smallca/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/newen-systems/smallca/releases/tag/v0.1.0
