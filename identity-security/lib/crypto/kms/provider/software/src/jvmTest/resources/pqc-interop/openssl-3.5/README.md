# OpenSSL 3.5+ Post-Quantum Interoperability Fixtures

Generated with OpenSSL 3.5.10 (`alpine:edge`) via `generate-openssl-fixtures.sh`.

## Exact Reproduction Command

```sh
docker run --rm -v "$PWD:/out" alpine:edge sh -c \
  "apk add --no-cache openssl >/dev/null 2>&1 && sh /out/generate-openssl-fixtures.sh"
```

## Included Parameter Sets

- `ML-DSA-44` (RFC 9881 OID `2.16.840.1.101.3.4.3.17`)
- `ML-DSA-65` (RFC 9881 OID `2.16.840.1.101.3.4.3.18`)
- `ML-DSA-87` (RFC 9881 OID `2.16.840.1.101.3.4.3.19`)
- `SLH-DSA-SHA2-128f` (RFC 9909 OID `2.16.840.1.101.3.4.3.21`)
- `SLH-DSA-SHAKE-128f` (RFC 9909 OID `2.16.840.1.101.3.4.3.27`)
- `SLH-DSA-SHA2-256f` (RFC 9909 OID `2.16.840.1.101.3.4.3.25`)

Each directory contains:
- `ca.key.pem`, `ca.key.der`, `ca.pub.der`: CA private key (PKCS#8) and public key (SPKI)
- `ca.cert.pem`, `ca.cert.der`: Self-signed root CA X.509 certificate
- `leaf.key.pem`, `leaf.key.der`, `leaf.pub.der`: Leaf private key (PKCS#8) and public key (SPKI)
- `leaf.cert.pem`, `leaf.cert.der`: CA-signed leaf X.509 certificate
- `ca.crl.pem`, `ca.crl.der`: CA-signed X.509 CRL revoking the leaf certificate
- `message.sig`: Pure raw signature over `../message.bin` (`openssl pkeyutl -sign -rawin`)
