# OpenSSL 3.5+ ML-KEM (FIPS 203) Interoperability Fixtures

Generated with OpenSSL 3.5.10 (`alpine:edge`) via `generate-openssl-kem-fixtures.sh`.

## Exact Reproduction Command

```sh
docker run --rm -v "$PWD:/out" alpine:edge sh -c \
  "apk add --no-cache openssl >/dev/null 2>&1 && sh /out/generate-openssl-kem-fixtures.sh"
```

## Included Parameter Sets

- `ML-KEM-512` (RFC 9935 OID `2.16.840.1.101.3.4.4.1`, IANA HPKE KEM `0x0040`)
- `ML-KEM-768` (RFC 9935 OID `2.16.840.1.101.3.4.4.2`, IANA HPKE KEM `0x0041`)
- `ML-KEM-1024` (RFC 9935 OID `2.16.840.1.101.3.4.4.3`, IANA HPKE KEM `0x0042`)

Each directory contains:
- `key.pem`, `key.der`: RFC 9935 PKCS#8 private key
- `pub.der`: RFC 9935 SubjectPublicKeyInfo public encapsulation key (absent parameters)
- `ciphertext.bin`: Encapsulation ciphertext produced by `openssl pkeyutl -encap`
- `secret.bin`: Expected 32-byte shared secret verified by `openssl pkeyutl -decap`
