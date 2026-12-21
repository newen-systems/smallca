# Revoke certificates with an offline CRL

smallca revokes with certificate revocation lists (CRLs): signed files you publish like
any static file. There is no OCSP responder and no service to run. A CA records revoked
serials in a revocation database beside its certificate, and `crl create` signs a CRL
from it.

Each CA publishes its own CRL: the root lists revoked intermediates, an intermediate
lists revoked leaves and mTLS client certificates.

## 1. Point certificates at the CRL

Clients find a CRL through the CRL Distribution Points extension. Add it when you issue,
with a URL you will serve the file from (plain http is normal for CRLs, because the file
is signed):

```sh
smallca intermediate create --root-dir ca --subject "CN=Example Issuing CA" \
  --cert-out issuing.crt --key-out issuing.key --permitted-dns example.test \
  --crl-url http://pki.example.test/root.crl --password-file root.pass
smallca leaf create --issuer-cert issuing.crt --issuer-key issuing.key \
  --subject web.example.test --cert-out web.crt --key-out web.key \
  --crl-url http://pki.example.test/issuing.crl
```

Certificates issued without `--crl-url` can still be checked by clients you give the CRL
file to directly (step 5). Adding or changing a URL re-issues a leaf. An existing
intermediate with different URLs is an error, as for any other profile change. Leaving
`--crl-url` out keeps the URLs of the certificate already at `--cert-out`, also when it
renews, so a run that forgets the flag never drops them. Delete the certificate to issue
one without them.

## 2. Revoke

```sh
# A leaf or client certificate of the intermediate
smallca crl revoke --issuer-cert issuing.crt --cert web.crt --reason keyCompromise

# By serial, when you no longer have the file: bare digits are decimal, hex needs
# colons (as certificate inspect prints it) or 0x (add it to openssl x509 -serial output)
smallca crl revoke --issuer-cert issuing.crt --serial 3d:5e:90:12 --reason superseded
```

`--cert` checks that this CA issued the certificate and refuses one from another issuer.
The database (`issuing.crl-db.json` here, or `--db`) is append-only: a serial cannot be
un-revoked, and revoking it again changes nothing. Revoking reads no key.

## 3. Sign and publish the CRL

```sh
smallca crl create --issuer-cert issuing.crt --issuer-key issuing.key \
  --crl-der-out /srv/www/pki/issuing.crl --crl-out /etc/nginx/tls/issuing.crl.pem \
  --next-update 7d --renew-before 2d
```

Publish the DER file at the URL in `--crl-url`, on any web server or object store. RFC
5280 expects DER over http, served as `application/pkix-crl`. Keep a PEM copy for servers
that read CRLs from disk (step 5).

## 4. Re-sign on a schedule, and monitor it

A CRL has a `nextUpdate`. After it, clients that check revocation reject every
certificate of that CA. Run the same `crl create` command daily. It re-signs only when
something was revoked or `nextUpdate` is within `--renew-before`, so most runs report
`changed:false` and leave the files alone. A systemd timer:

```ini
# /etc/systemd/system/smallca-crl.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/smallca crl create --issuer-cert /srv/pki/issuing.crt \
  --issuer-key /srv/pki/issuing.key --crl-der-out /srv/www/pki/issuing.crl \
  --crl-out /etc/nginx/tls/issuing.crl.pem --quiet
# nginx reads ssl_crl only when it loads its configuration
ExecStartPost=/usr/bin/systemctl reload nginx

# /etc/systemd/system/smallca-crl.timer
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
```

The Ansible modules `newen_systems.smallca.crl_revoke` and `newen_systems.smallca.crl`
do the same from a playbook, with check mode.

Monitor the published CRLs from another host. This exits 3 when a CRL has expired or is
missing, or when a certificate in the chain is revoked. As with OpenSSL's
`-crl_check_all`, it needs the CRL of every CA in the chain:

```sh
curl -fsSo /tmp/root.crl http://pki.example.test/root.crl
curl -fsSo /tmp/issuing.crl http://pki.example.test/issuing.crl
smallca certificate verify --roots root.crt --cert web-fullchain.pem \
  --crl /tmp/issuing.crl --crl /tmp/root.crl --quiet
```

`smallca certificate inspect --file issuing.crl` shows the CRL number, `nextUpdate` and
every revoked serial.

## 5. Which clients check

Revocation only works where the client checks it. Test the clients you use with a
revoked certificate.

| Client | Checks CRLs |
|---|---|
| Windows (CryptoAPI, Schannel, IIS client certificates) | Yes, by default, from the CDP URL. |
| Java | Only with `-Dcom.sun.net.ssl.checkRevocation=true -Dcom.sun.security.enableCRLDP=true`. |
| nginx mTLS | `ssl_crl /etc/nginx/tls/crls.pem;` Put the CRL of every CA in the chain in that file, or verification fails with "unable to get certificate CRL". |
| HAProxy mTLS | `crl-file` on the `bind` line, again with every CA's CRL. Reload HAProxy after each new CRL. |
| Apache mTLS | `SSLCARevocationFile` with `SSLCARevocationCheck chain`. |
| OpenSSL | `openssl verify -crl_check_all -CRLfile crls.pem -CAfile root.crt -untrusted issuing.crt web.crt` |
| smallca | `certificate verify --crl FILE` (repeatable): the CRL of every CA in the chain is required. |
| Browsers (Chrome, Edge, Firefox, Safari) | No, not for a private CA. |
| Go (`crypto/tls`), curl by default, most HTTP libraries | No. curl checks only with `--crlfile`. |

For services and clients that do not check, short leaf lifetimes are the only limit on
a stolen key. Keep them short (`leaf create --not-after 30d` or less) and renew from a
timer.

## 6. Revoke a compromised intermediate

The root's CRL is signed with the root key, so it is an offline step:

```sh
smallca crl revoke --root-dir ca --cert issuing.crt --reason cACompromise
smallca crl create --root-dir ca --crl-der-out root.crl --next-update 90d \
  --renew-before 30d --password-file root.pass
```

Publish `root.crl` at the URL you gave the intermediates with `--crl-url`. A client that
checks the whole chain (nginx, HAProxy, Apache, `-crl_check_all`, smallca) then rejects
every leaf of that intermediate. Then create a new intermediate and re-issue its leaves.

Because the root CRL needs the root key, give it a long `--next-update` and put the
re-sign in your root ceremony calendar, well before `nextUpdate`. If it expires, clients
that check the chain reject every certificate under the root.
