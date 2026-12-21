# Pair smallca with step-ca for ACME

smallca has no network service. When clients need ACME (certbot, Caddy, Traefik,
cert-manager's ACME issuer), run [step-ca](https://smallstep.com/docs/step-ca/) as the
online issuer and keep smallca as the offline root. smallca signs step-ca's intermediate
with a short lifetime and critical name constraints, so a stolen step-ca key can only
issue for your zone, and only until that intermediate expires. Expiry, plus the root's
CRL for the clients that check it (step 9), is how that key stops working.

The commands use the zone `example.test` and the network `192.0.2.0/24`. Replace both.

## 1. Create the intermediate key and CSR on the step-ca host

```sh
step certificate create "Example ACME Intermediate CA" intermediate.csr intermediate_ca_key --csr
```

This makes an ECDSA P-256 key, encrypted with the password you enter. Only the CSR
leaves the host. Note its public key fingerprint and compare it at the signing step:

```sh
smallca certificate inspect --file intermediate.csr
```

## 2. Sign it offline with the root

On the machine that holds the root (see `root-in-a-secret-manager.md`):

```sh
smallca intermediate sign --root-dir ca --csr intermediate.csr \
  --cert-out intermediate_ca.crt --chain-out root_ca.crt \
  --path-len 0 --permitted-dns example.test --permitted-ip 192.0.2.0/24 \
  --not-after 90d --crl-url http://pki.example.test/root.crl --password-file root.pass
```

- `--path-len 0` stops step-ca from creating further CA certificates.
- `--permitted-dns` and `--permitted-ip` go in a critical name constraint. Leave out
  `--permitted-ip` if no certificate needs an IP SAN. smallca then excludes every IP
  address (`"ip_constraints_defaulted": true` in the output).
- `--not-after 90d` keeps the exposure short. Never use the 10-year default for an
  online issuer.
- The CSR's own extensions (CA flag, key usage, SANs) are ignored. The profile comes
  only from these flags.

URI and email names are not constrained. RFC 5280 has no way to say "no URIs at all",
and copying the DNS zone into URI and email constraints changes what clients accept
for those names in ways few of them test. Deny URI and email names in step-ca's
policy instead (step 4).

## 3. Install it in step-ca

Run `step ca init` once, then replace what it generated:

- `certs/root_ca.crt` with smallca's `root_ca.crt`, and delete `secrets/root_ca_key`.
  The root key never goes on the step-ca host.
- `certs/intermediate_ca.crt` with the signed certificate, and
  `secrets/intermediate_ca_key` with the key from step 1.

Clients bootstrap with the root fingerprint in hex: drop the `sha256:` prefix and the
colons from smallca's `fingerprint_sha256`.

## 4. Match step-ca's policy and lifetimes to the constraints

In `config/ca.json`, under `authority`:

```json
"policy": {
  "x509": {
    "allow": { "dns": ["example.test", "*.example.test"], "ip": ["192.0.2.0/24"] }
  }
},
"claims": {
  "minTLSCertDuration": "24h",
  "defaultTLSCertDuration": "72h",
  "maxTLSCertDuration": "168h"
}
```

The name constraint protects you after a key theft. The policy refuses bad requests
before anything is signed, and it logs them. With an allow list, step-ca refuses any
name type the list does not cover, including URIs and emails. Keep leaf lifetimes
between 24 hours and 7 days, with renewal automated on every client.

On the ACME provisioner, allow DNS-01 only:

```json
{ "type": "ACME", "name": "acme", "challenges": ["dns-01"] }
```

On a flat LAN, any host that can answer for an address (ARP or DNS spoofing) passes
HTTP-01 and TLS-ALPN-01. DNS-01 proves control of the zone instead. Give each client a
DNS credential scoped to its own `_acme-challenge` record, and point step-ca at the
authoritative resolver.

## 5. Keep the intermediate key off clear disk

The key from step 1 is encrypted. Give step-ca its password from a systemd credential
(`LoadCredentialEncrypted=`) or another source that is not a plain file. Better still,
keep the key in a YubiKey, a PKCS#11 HSM or a cloud KMS, which step-ca supports through
its `kms` setting: then the key cannot be copied at all.

## 6. Send issuance logs off the host

Set `"logger": {"format": "json"}` in `ca.json` and forward step-ca's journal to central
logging. Alert on policy denials and on any issued name outside the names you expect.
A thief using a copied key does not go through step-ca, so those logs show only what
step-ca itself signed.

## 7. Renew the intermediate, one command

Run the command from step 2 again, unchanged, from a timer or a runbook every week.
`intermediate sign` keeps the existing certificate until its renewal window (the last
third of a 90-day lifetime, so 30 days before expiry), then signs the same CSR again.
Install the new `intermediate_ca.crt` and restart step-ca (or send it `SIGHUP`). To change the key, make a new
CSR (step 1) and sign that instead.

Monitor expiry on the step-ca host. This needs no root key, and it exits 3 when fewer
than 30 days are left:

```sh
smallca certificate verify --roots root_ca.crt --cert intermediate_ca.crt --min-remaining 30d
```

## 8. Check that your clients enforce the constraints

Some TLS stacks skip name constraints. Test each client type you use with a throwaway
intermediate, never the real one:

```sh
smallca intermediate create --root-dir ca --subject "CN=Constraint Test CA" \
  --cert-out test-ca.crt --key-out test-ca.key --fullchain-out test-ca-full.pem \
  --permitted-dns example.test --not-after 1d --password-file root.pass
smallca leaf create --issuer-cert test-ca.crt --issuer-key test-ca.key \
  --subject outside.other --cert-out bad.crt --key-out bad.key
openssl s_server -accept 8443 -cert bad.crt -key bad.key -cert_chain test-ca.crt -www &
curl --cacert ca/root.crt --resolve outside.other:8443:127.0.0.1 https://outside.other:8443/
```

Every client must refuse the connection. A client that connects ignores name
constraints, so give it a narrower trust store or do not let it trust this root.
Delete the test files afterwards.

## 9. If the step-ca key is stolen

Revoke the intermediate in the root's database, sign the root CRL offline and publish it
at the `--crl-url` from step 2:

```sh
smallca crl revoke --root-dir ca --cert intermediate_ca.crt --reason cACompromise
smallca crl create --root-dir ca --crl-der-out root.crl --next-update 90d \
  --renew-before 30d --password-file root.pass
```

Clients that check the whole chain then reject its leaves. The rest rely on the short
intermediate lifetime. Then issue a new intermediate (steps 1 to 3). See `revocation.md`
for publishing the CRL and re-signing it before it expires.

## Without ACME

If nothing needs ACME, skip the online issuer:

- Kubernetes: `cert-manager-ca-issuer.md` gives cert-manager's CA Issuer an intermediate
  made with the same `--path-len 0`, constraint and lifetime flags.
- Hosts and appliances: run `smallca leaf create` (or the `newen_systems.smallca.leaf`
  Ansible module) from a timer on the host that holds the intermediate. It keeps a
  valid certificate and re-issues inside the renewal window, so the same command runs
  every day.
