# Post-quantum certificates (ML-DSA)

smallca can sign with ML-DSA (FIPS 204) instead of ECDSA or RSA. It is opt-in: without
`--kty AKP` every command still makes EC keys (RSA 3072 with `--kty RSA`).

The flags follow RFC 9964 (ML-DSA for JOSE and COSE), as `--kty` and `--crv` already
follow the JWK names of RFC 7518: the key type is `AKP` (Algorithm Key Pair) and `--alg`
names the FIPS 204 parameter set.

```sh
smallca root create --root-dir ca --subject "CN=Lab PQ Root" --kty AKP --password-file pass.txt
smallca intermediate create --root-dir ca --subject "CN=Lab PQ Issuing" --kty AKP \
  --cert-out issuing.crt --key-out issuing.key --fullchain-out issuing-full.pem --password-file pass.txt
smallca leaf create --issuer-cert issuing.crt --issuer-key issuing.key --kty AKP \
  --subject web.example.test --cert-out web.crt --key-out web.key --fullchain-out web-full.pem
```

- `--alg ML-DSA-44|ML-DSA-65|ML-DSA-87` picks the parameter set. The default is
  `ML-DSA-65` (NIST security category 3). `--alg` applies to `--kty AKP` only, and
  `--crv` and `--size` do not apply to AKP. Larger sets give bigger keys and signatures: an ML-DSA-65 signature is
  3,309 bytes, against about 100 for ECDSA P-384.
- `csr create --kty AKP` makes an ML-DSA key and CSR. `leaf sign` and
  `intermediate sign` accept ML-DSA CSRs from any parameter set.
- Keys are PKCS#8 PEM. The root key is encrypted the same way as an EC or RSA root key.
- A chain can mix algorithms, for example an EC leaf under an ML-DSA intermediate, but
  a client must then support both.

## Which clients were tested

Tested on 2026-12-17 with a smallca root, intermediate and leaf, all ML-DSA:

| Client | Result |
|---|---|
| Go 1.27 `crypto/x509` and `crypto/tls` (smallca itself) | chain verifies, TLS 1.3 mTLS handshake works |
| OpenSSL 3.6.4 and 4.1.0 | `openssl verify` (also with `-x509_strict`), CSR and key parsing, TLS 1.3 server and client |
| LibreSSL 3.3.6 (macOS `/usr/bin/openssl`) | fails: cannot decode ML-DSA public keys |

OpenSSL supports ML-DSA from 3.5. Browsers, Java, NSS (Firefox, FreeIPA), Windows
(Schannel, CryptoAPI) and other TLS stacks are untested. Check each client before you
put an ML-DSA certificate in front of it, and keep EC for anything public-facing.
