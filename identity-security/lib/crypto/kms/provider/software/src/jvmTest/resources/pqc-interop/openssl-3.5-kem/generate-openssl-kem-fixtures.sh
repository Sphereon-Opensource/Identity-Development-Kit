#!/bin/sh
set -eu
OUT=/out
openssl version > "$OUT/openssl-version.txt"

for ALG in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do
  D="$OUT/$ALG"
  mkdir -p "$D"
  openssl genpkey -algorithm "$ALG" -out "$D/key.pem"
  openssl pkey -in "$D/key.pem" -outform DER -out "$D/key.der"
  openssl pkey -in "$D/key.pem" -pubout -outform DER -out "$D/pub.der"
  openssl pkeyutl -encap -pubin -inkey "$D/pub.der" -keyform DER -out "$D/ciphertext.bin" -secret "$D/secret.bin"
  openssl pkeyutl -decap -inkey "$D/key.der" -keyform DER -in "$D/ciphertext.bin" -secret "$D/secret-decap.bin"
  cmp "$D/secret.bin" "$D/secret-decap.bin"
  rm -f "$D/secret-decap.bin"
done
echo "ALL OPENSSL 3.5+ ML-KEM FIXTURES GENERATED AND SELF-VERIFIED"