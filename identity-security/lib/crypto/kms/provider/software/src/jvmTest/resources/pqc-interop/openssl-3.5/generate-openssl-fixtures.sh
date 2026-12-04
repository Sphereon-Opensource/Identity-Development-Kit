#!/bin/sh
set -eu
OUT=/out
openssl version > "$OUT/openssl-version.txt"
printf 'Sphereon PQC OpenSSL 3.5+ Interop Test Message' > "$OUT/message.bin"

for ALG in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f SLH-DSA-SHA2-256f; do
  D="$OUT/$ALG"
  mkdir -p "$D/ca/newcerts"
  touch "$D/ca/index.txt"
  echo 01 > "$D/ca/serial"
  echo 01 > "$D/ca/crlnumber"

  cat > "$D/ca/openssl.cnf" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = $D/ca
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = default
policy = policy_loose
default_days = 3650
default_crl_days = 365
x509_extensions = v3_leaf
crl_extensions = crl_ext

[ policy_loose ]
commonName = supplied

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign

[ v3_leaf ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature

[ crl_ext ]
authorityKeyIdentifier = keyid:always
EOF

  # 1. Generate CA key + self-signed root CA cert
  openssl genpkey -algorithm "$ALG" -out "$D/ca.key.pem"
  openssl pkey -in "$D/ca.key.pem" -outform DER -out "$D/ca.key.der"
  openssl pkey -in "$D/ca.key.pem" -pubout -outform DER -out "$D/ca.pub.der"
  openssl req -x509 -new -key "$D/ca.key.pem" -out "$D/ca.cert.pem" -days 3650 -subj "/CN=OpenSSL $ALG Root CA" -config "$D/ca/openssl.cnf" -extensions v3_ca
  openssl x509 -in "$D/ca.cert.pem" -outform DER -out "$D/ca.cert.der"

  # 2. Generate leaf key + CSR + CA-signed leaf cert
  openssl genpkey -algorithm "$ALG" -out "$D/leaf.key.pem"
  openssl pkey -in "$D/leaf.key.pem" -outform DER -out "$D/leaf.key.der"
  openssl pkey -in "$D/leaf.key.pem" -pubout -outform DER -out "$D/leaf.pub.der"
  openssl req -new -key "$D/leaf.key.pem" -out "$D/leaf.csr.pem" -subj "/CN=OpenSSL $ALG Leaf"
  openssl ca -batch -config "$D/ca/openssl.cnf" -cert "$D/ca.cert.pem" -keyfile "$D/ca.key.pem" -in "$D/leaf.csr.pem" -out "$D/leaf.cert.pem" -extensions v3_leaf
  openssl x509 -in "$D/leaf.cert.pem" -outform DER -out "$D/leaf.cert.der"

  # 3. Verify chain with OpenSSL itself
  openssl verify -CAfile "$D/ca.cert.pem" "$D/leaf.cert.pem"

  # 4. Revoke leaf and generate CRL
  openssl ca -batch -config "$D/ca/openssl.cnf" -cert "$D/ca.cert.pem" -keyfile "$D/ca.key.pem" -revoke "$D/leaf.cert.pem"
  openssl ca -batch -config "$D/ca/openssl.cnf" -cert "$D/ca.cert.pem" -keyfile "$D/ca.key.pem" -gencrl -out "$D/ca.crl.pem"
  openssl crl -in "$D/ca.crl.pem" -outform DER -out "$D/ca.crl.der"

  # 5. Raw detached signature with leaf key
  openssl pkeyutl -sign -inkey "$D/leaf.key.pem" -rawin -in "$OUT/message.bin" -out "$D/message.sig"
  openssl pkeyutl -verify -pubin -inkey "$D/leaf.pub.der" -keyform DER -rawin -in "$OUT/message.bin" -sigfile "$D/message.sig"

  # Clean transient CA scratch dir
  rm -rf "$D/ca" "$D/leaf.csr.pem"
done
echo "ALL OPENSSL 3.5+ FIXTURES GENERATED AND SELF-VERIFIED"