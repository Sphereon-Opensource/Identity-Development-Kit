# Module lib-trust-eudi-wrp-impl

Default implementations of the EUDI wallet-relying party certificate services: access certificate parsing and profile validation, the CA-side access certificate profile builder, JWT and CWT encoding of registration certificates, the registration certificate verifier and KMS signer, the over-asking evaluator, the TS5 registrar read client and the mappers between the registration certificate and the TS5 model.

The signer trust evaluator, status resolver and registrar key resolver shipped here fail closed: a registration certificate is not accepted and a registrar response is not read until the application contributes real implementations with `@ContributesBinding(replaces = [...])`.
