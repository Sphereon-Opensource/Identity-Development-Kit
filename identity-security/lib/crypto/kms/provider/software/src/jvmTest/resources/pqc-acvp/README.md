# NIST ACVP Known-Answer Test (KAT) Fixtures

These JSON fixtures are compact slices extracted verbatim from the official NIST
ACVP-Server repository (`https://github.com/usnistgov/ACVP-Server`, `master` branch):

- `ml-dsa-keygen-fips204.json`: `gen-val/json-files/ML-DSA-keyGen-FIPS204/{prompt,expectedResults}.json`
  (one vector each for `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- `ml-dsa-sigver-fips204.json`: `gen-val/json-files/ML-DSA-sigVer-FIPS204/{prompt,expectedResults}.json`
  (one passing and one failing pure external-interface vector for each of `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- `slh-dsa-keygen-fips205.json`: `gen-val/json-files/SLH-DSA-keyGen-FIPS205/{prompt,expectedResults}.json`
  (one vector for each of the 12 pure FIPS 205 SHA2 and SHAKE parameter sets)
- `slh-dsa-sigver-fips205.json`: `gen-val/json-files/SLH-DSA-sigVer-FIPS205/{prompt,expectedResults}.json`
  (one passing and one failing pure external-interface vector for each of the 12 pure FIPS 205 parameter sets)
- `ml-kem-keygen-fips203.json`: `gen-val/json-files/ML-KEM-keyGen-FIPS203/{prompt,expectedResults}.json`
  (one deterministic `(d, z)` KeyGen vector each for `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`)
- `ml-kem-encapdecap-fips203.json`: `gen-val/json-files/ML-KEM-encapDecap-FIPS203/{prompt,expectedResults}.json`
  (one deterministic encapsulation vector and one decapsulation vector each for `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`)
- `hpke-pq-ml-kem-rfc9180.json`: extracted verbatim from the official IETF HPKE WG PQ test vectors
  (`https://github.com/hpkewg/hpke-pq/blob/main/test-vectors.json`) for Mode Base (`mode=0`) covering all 6
  pure and PQ/T hybrid KEMs: `ML-KEM-512` (`0x0040`, HKDF-SHA256, AES-128-GCM), `ML-KEM-768` (`0x0041`,
  HKDF-SHA256, AES-128-GCM), `ML-KEM-1024` (`0x0042`, HKDF-SHA384, AES-256-GCM), `MLKEM768-P256` (`0x0050`,
  HKDF-SHA256, AES-128-GCM), `MLKEM768-X25519` / X-Wing (`0x647A`, HKDF-SHA256, ChaCha20Poly1305), and
  `MLKEM1024-P384` (`0x0051`, HKDF-SHA384, AES-256-GCM) — including `ikmR`, recipient seeds, encapsulated
  keys, shared secrets, `suite_id`, derived `key`/`base_nonce`/`exporter_secret`, 10 sequential encryptions,
  and 5 exports each (60 encryptions and 30 exports total).
