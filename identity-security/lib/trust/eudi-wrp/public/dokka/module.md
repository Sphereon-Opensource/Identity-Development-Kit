# Module lib-trust-eudi-wrp-public

Public model and service interfaces for EUDI wallet-relying party certificates: the access certificate (WRPAC, ETSI TS 119 411-8) and the registration certificate (WRPRC, ETSI TS 119 475), the over-asking check against registered credentials, and the EC TS5 registrar data model and read API.

Use it to read a relying party's access certificate, check its profile, decode and verify a registration certificate presented in `verifier_info`, `issuer_info` or the mdoc `euWrprc` member, and compare a presentation request with what the relying party registered. Trust in the access CA and in the registration certificate provider is not decided here: callers inject a signer trust evaluator and a status resolver backed by their trust configuration.
