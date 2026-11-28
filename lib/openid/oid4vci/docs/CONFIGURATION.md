# OID4VCI Configuration Guide

This document covers all configuration options for the OID4VCI issuer and client modules.

## Overview

Configuration follows three tiers:

| Tier | Interface | Scope | Purpose |
|---|---|---|---|
| **Issuer config** | `Oid4vciIssuerConfigProvider` | Per issuer | Metadata, credential configurations, signing key |
| **Issuance policy** | `CredentialIssuancePolicyConfig` | Per credential configuration | IAE requirements, allowed grants, nonce TTL, encryption, deferred retry |
| **Issuance lifecycle hook** | `Oid4vciIssuanceLifecycleHook` | Per issuer / credential set | Protocol lifecycle phases and opaque connector fields owned by EDK/VDX |
| **Client config** | `Oid4vciClientConfig` | Per client/wallet | Client ID, nonce behavior, polling settings |

All properties use the IDK `ConfigService` with hierarchical resolution (App → Tenant → Principal). Properties can be set via YAML, environment variables, or the settings store.

---

## Issuer Configuration

### `Oid4vciIssuerConfigProvider`

Supplies issuer metadata for the `/.well-known/openid-credential-issuer` endpoint.

| Property | Type | Required | Description |
|---|---|---|---|
| `issuerIdentifier` | `String` | Yes | The issuer's identifier URL (must be HTTPS, or `http://localhost` for development) |
| `credentialConfigurations` | `Map<String, CredentialConfigurationSupported>` | Yes | Supported credential configurations keyed by `credential_configuration_id` |
| `authorizationServers` | `List<String>?` | No | OAuth 2.0 Authorization Server identifiers. If omitted, the issuer URL is used as the AS. |
| `display` | `List<DisplayProperties>?` | No | Issuer display properties (name, locale, logo) for wallet UIs |
| `signingKey` | `ManagedIdentifierOptsOrResult?` | No | Key for signing issuer metadata (OID4VCI 1.1 `signed_metadata` field) |

#### Signed Metadata Behavior

When `signingKey` is configured:
- `GET /.well-known/openid-credential-issuer` with `Accept: application/jwt` returns a signed JWT
- JSON responses include the `signed_metadata` field containing the signed JWT
- The JWT uses `typ: openidvci-issuer-metadata+jwt`

When `signingKey` is null:
- JWT requests receive HTTP 406 Not Acceptable
- JSON responses omit `signed_metadata`

---

## Config-Driven Issuer Metadata

`ConfigDrivenOid4vciIssuerConfigProvider` reads issuer metadata and credential configurations
directly from ConfigService properties. This is the simplest deployment option — no credential
design store is needed. Credential configuration IDs are declared explicitly as a comma-separated
list so there is no ambiguity about which credentials are active.

### Root namespace

```
sphereon.oid4vci.issuer.*
```

### Issuer-level properties

| Property key | Type | Required | Description |
|---|---|---|---|
| `sphereon.oid4vci.issuer.identifier` | String | Yes | Issuer identifier URL (used as `credential_issuer` in metadata) |
| `sphereon.oid4vci.issuer.authorizationServers` | String (comma-separated) | No | OAuth 2.0 Authorization Server URLs. Omit to use the issuer URL as the AS. |
| `sphereon.oid4vci.issuer.credentialConfigurationIds` | String (comma-separated) | Yes | IDs of credential configurations to expose. Each ID must have a corresponding `credentials.<id>.*` block. |
| `sphereon.oid4vci.issuer.display.name` | String | No | Human-readable issuer name shown in wallet UIs |
| `sphereon.oid4vci.issuer.display.locale` | String | No | BCP47 locale for the display name (e.g. `en-US`) |

### Per-credential configuration properties

Each credential configuration ID listed in `credentialConfigurationIds` is configured under:

```
sphereon.oid4vci.issuer.credentials.<credentialConfigurationId>.*
```

| Property key (relative) | Type | Default | Description |
|---|---|---|---|
| `format` | String | `dc+sd-jwt` | OID4VCI credential format. Not VCDM: `dc+sd-jwt` (IETF SD-JWT VC), `mso_mdoc`. VCDM 1.1: `jwt_vc_json`, `jwt_vc_json-ld` (JWT with JSON-LD) and `ldp_vc` (Data Integrity). VCDM 2.0 (W3C media types): `vc` (Data Integrity, `application/vc`), `vc+jwt` and `vc+sd-jwt` (VC-JOSE-COSE section 3.2.1, see below). The format must agree with the base `@context` of the credential definition: `https://www.w3.org/2018/credentials/v1` for the 1.1 formats, `https://www.w3.org/ns/credentials/v2` for the 2.0 formats; a contradiction is refused. `vc+cose` (VCDM 2.0) is not issuable yet |
| `scope` | String | _(none)_ | OAuth2 scope string for this credential configuration |
| `vct` | String | _(none)_ | Verifiable Credential Type URI for the IETF `dc+sd-jwt` format |
| `doctype` | String | _(none)_ | Document type (mso_mdoc format) |
| `signingAlgorithms` | String (comma-separated) | _(none)_ | Signing algorithms for credential signing, e.g. `ES256,ES384` |
| `bindingMethods` | String (comma-separated) | _(none)_ | Cryptographic binding methods, e.g. `jwk,did:key,did:jwk` |
| `proofTypes.jwt.signingAlgorithms` | String (comma-separated) | _(none)_ | Signing algorithms accepted in JWT proofs, e.g. `ES256` |
| `credentialDefinition.types` | String (comma-separated) | _(none)_ | W3C VC type array (jwt_vc_json format), e.g. `VerifiableCredential,UniversityDegreeCredential` |
| `display.name` | String | _(none)_ | Human-readable credential name shown in wallet UIs |
| `display.locale` | String | _(none)_ | BCP47 locale for the credential display name |

### VCDM 2.0 credentials secured with SD-JWT (`vc+sd-jwt`)

`vc+sd-jwt` issues a VCDM 2.0 credential as an SD-JWT (RFC 9901), as defined by W3C Securing Verifiable Credentials using JOSE and COSE, section 3.2.1. The credential document is the JWT claims set; the response value is the compact `<jwt>~<disclosure>~...~` serialization. The JWT header carries `typ: vc+sd-jwt` and `cty: vc`. Declare it like `vc+jwt`: a `credentialDefinition` with the credential types and, when needed, additional `@context` entries after the VCDM 2.0 base. It is not `dc+sd-jwt`: there is no `vct`, and the two identifiers are never aliases.

Which claims are selectively disclosable follows the credential design, the same policy source as `dc+sd-jwt`, applied to the claims of `credentialSubject`:

- A design claim path is relative to `credentialSubject` (`name`, `address.street`). A top-level subject claim without a policy is selectively disclosable, except the subject `id` and `type`.
- A nested claim is selectively disclosable only when its policy says so and its parent stays in the clear.
- Arrays are disclosed or hidden as a whole. A policy that omits a claim removes it from the credential, as for `dc+sd-jwt`.
- Nothing outside `credentialSubject` is selectively disclosable: `@context`, `type`, `issuer`, `id`, `validFrom`, `validUntil`, `credentialStatus`, and the registered claims `iss`, `jti`, `iat`, `exp` and `cnf` stay in the signed payload.
- Subject claim names must not contain a `.`, because disclosure paths are dotted.

Holder binding is a `cnf` claim holding the key from the verified proof (`jwk`, or `kid` for a DID verification method). Status uses the document's Bitstring Status List `credentialStatus`, as for `vc+jwt`. A governed profile transform runs on the VCDM document before it is secured, and cannot change the protected fields. A VCDM 1.1 base context is refused. Verifier presentation of `vc+sd-jwt` is not supported yet.

### Configuration examples

#### YAML

```yaml
sphereon:
  oid4vci:
    issuer:
      identifier: https://issuer.example.com
      authorizationServers: https://as.example.com
      credentialConfigurationIds: UniversityDegree,MembershipCard
      display:
        name: Example University
        locale: en-US
      credentials:
        UniversityDegree:
          format: jwt_vc_json
          scope: degree
          signingAlgorithms: ES256,ES384
          bindingMethods: jwk,did:key
          proofTypes:
            jwt:
              signingAlgorithms: ES256
          credentialDefinition:
            types: VerifiableCredential,UniversityDegreeCredential
          display:
            name: University Degree
            locale: en-US
        MembershipCard:
          format: dc+sd-jwt
          scope: membership
          vct: https://credentials.example.com/membership
          signingAlgorithms: ES256
          bindingMethods: jwk
          proofTypes:
            jwt:
              signingAlgorithms: ES256
          display:
            name: Membership Card
            locale: en-US
```

#### Environment variables

```bash
SPHEREON_OID4VCI_ISSUER_IDENTIFIER=https://issuer.example.com
SPHEREON_OID4VCI_ISSUER_AUTHORIZATIONSERVERS=https://as.example.com
SPHEREON_OID4VCI_ISSUER_CREDENTIALCONFIGURATIONIDS=UniversityDegree,MembershipCard
SPHEREON_OID4VCI_ISSUER_DISPLAY_NAME=Example University
SPHEREON_OID4VCI_ISSUER_DISPLAY_LOCALE=en-US

# UniversityDegree credential configuration
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_FORMAT=jwt_vc_json
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_SCOPE=degree
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_SIGNINGALGORITHMS=ES256,ES384
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_BINDINGMETHODS=jwk,did:key
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_PROOFTYPES_JWT_SIGNINGALGORITHMS=ES256
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_CREDENTIALDEFINITION_TYPES=VerifiableCredential,UniversityDegreeCredential
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_DISPLAY_NAME=University Degree
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_DISPLAY_LOCALE=en-US

# MembershipCard credential configuration
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_FORMAT=dc+sd-jwt
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_SCOPE=membership
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_VCT=https://credentials.example.com/membership
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_SIGNINGALGORITHMS=ES256
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_BINDINGMETHODS=jwk
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_PROOFTYPES_JWT_SIGNINGALGORITHMS=ES256
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_DISPLAY_NAME=Membership Card
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_DISPLAY_LOCALE=en-US
```

### Deployment wiring

`ConfigDrivenOid4vciIssuerConfigProvider` is NOT annotated with `@ContributesBinding`. The deployment
module must explicitly wire it as the active `Oid4vciIssuerConfigProvider`:

```kotlin
@ContributesTo(AppScope::class)
interface MyIssuerModule {
    @Provides
    fun provideIssuerConfigProvider(
        impl: ConfigDrivenOid4vciIssuerConfigProvider,
    ): Oid4vciIssuerConfigProvider = impl
}
```

This is the same pattern used by `DesignBackedOid4vciIssuerConfigProvider`, giving deployment modules
explicit control over which provider is active.

### Relationship to per-credential issuance policy

The properties under `sphereon.oid4vci.issuer.credentials.<id>.*` serve two distinct purposes:

- **Metadata properties** (format, scope, vct, doctype, signing algorithms, binding methods, display)
  are read by `ConfigDrivenOid4vciIssuerConfigProvider` to build the `/.well-known/openid-credential-issuer`
  response.
- **Policy properties** (iae, grants, nonce, deferred, encryption) are read by
  `DefaultCredentialIssuancePolicyResolver` at issuance time to enforce access control.

Both use the same `sphereon.oid4vci.issuer.credentials.<id>` namespace prefix, so all properties
for a credential are grouped together in configuration.

---

## Credential Designs, Credential Channels, and Connector Invocations

OID4VCI does not introduce a separate semantic channel. The semantic model binds
claims to one or more **credential channels**: for example an SD-JWT credential
channel identified by `dc+sd-jwt` and `vct`, or an mdoc credential channel
identified by `mso_mdoc` and `doctype`. OID4VCI then offers and issues those
credential configurations by `credential_configuration_id`.

That keeps the layers separate:

- **IDK** can run the simple config-driven issuer shown above. It advertises the
  configured credential ids and can issue credentials without a credential-design
  store or connector registry.
- **EDK** adds credential design, semantic authoring, the issuance pipeline, and
  connector invocation execution. EDK owns the neutral runtime model and does
  not import VDX product packages.
- **VDX** exposes the product REST facade for managing persisted connector
  instances, resources, semantic bindings, routes, and invocation bindings at
  `/api/connector/v1`.

A connector invocation binding describes a durable action that can run at a
named OID4VCI lifecycle stage. The binding points at a connector target or route,
declares whether it enriches fields, exports data, writes to a vault, or sends a
notification, and carries subset mapping plus execution policy. The same
`PipelineConfiguration.invocationBindings` list is used for all OID4VCI phases;
there is no separate OID4VCI compatibility pipeline.

### Registering an invocation binding through VDX

The REST layer is hosted by VDX. A VDX-hosted issuer or monolith registers
connector invocation bindings through:

```http
POST /api/connector/v1/invocation/bindings
Authorization: Bearer <operator access token>
Content-Type: application/json
```

```json
{
  "binding": {
    "invocationBindingId": "issuer-config-1:credential-request:hr-profile",
    "ownerSurface": "OID4VCI",
    "ownerReference": "issuer-config-1",
    "stage": "OID4VCI_CREDENTIAL_REQUEST",
    "role": "ENRICHMENT_SOURCE",
    "target": {
      "routeId": "hr-profile-route"
    },
    "exchangeMode": "PLATFORM_INITIATED_PULL",
    "subsetMapping": {
      "inputFields": [
        { "connectorField": "employee_id" }
      ],
      "producedFields": [
        { "canonicalFieldPath": "employee.givenName" },
        { "canonicalFieldPath": "employee.familyName" },
        { "canonicalFieldPath": "employment.department" }
      ]
    },
    "logicalContext": {
      "tenantId": "tenant-1"
    },
    "executionPolicy": {
      "timing": "INLINE_REQUIRED",
      "failureEffect": "FAIL_PROTOCOL"
    }
  }
}
```

Semantic bindings are optional and still live on the connector surface. When
present, they describe which semantic catalog/profile/set attribute a connector
resource or field contributes:

```http
POST /api/connector/v1/semantic/bindings
Authorization: Bearer <operator access token>
Content-Type: application/json
```

```json
{
  "semanticBindingId": "hr-profile:first-name",
  "resourceDescriptorId": "hr-profile-response",
  "fieldDescriptorId": "first_name",
  "bindingKind": "ATTRIBUTE_FIELD",
  "connectorId": "hr-workday-profile",
  "semanticReference": {
    "referenceType": "SEMANTIC_ATTRIBUTE",
    "referenceId": "acme-employee-profile:employee.given_name"
  },
  "validationMode": "WARN"
}
```

### Binding connector invocations into an OID4VCI pipeline

The OID4VCI issuer calls `Oid4vciIssuanceLifecycleHook.initializeOffer(...)`.
The IDK default hook is a no-op. EDK deployments bind a connector-backed hook
that resolves `PipelineConfiguration` and VDX deployments make those connector
bindings durable and registrable.

The resolved model is the important contract:

```kotlin
PipelineConfiguration(
    pipelineId = "acme-employee-issuance",
    invocationBindings = listOf(
        ConnectorInvocationBinding(
            invocationBindingId = ConnectorInvocationBindingId("issuer-config-1:start:audit"),
            ownerSurface = ConnectorOwnerSurface.OID4VCI,
            ownerReference = "issuer-config-1",
            stage = ConnectorInvocationStage.OID4VCI_START,
            role = ConnectorInvocationRole.NOTIFICATION,
            target = ConnectorInvocationTarget(routeId = ConnectorRouteId("issuance-audit-route")),
            exchangeMode = ConnectorExchangeMode.PLATFORM_INITIATED_PUSH,
            logicalContext = ConnectorLogicalContext(tenantId = "tenant-1"),
        ),
        ConnectorInvocationBinding(
            invocationBindingId = ConnectorInvocationBindingId("issuer-config-1:token:risk"),
            ownerSurface = ConnectorOwnerSurface.OID4VCI,
            ownerReference = "issuer-config-1",
            stage = ConnectorInvocationStage.OID4VCI_TOKEN,
            role = ConnectorInvocationRole.ENRICHMENT_SOURCE,
            target = ConnectorInvocationTarget(routeId = ConnectorRouteId("risk-score-route")),
            exchangeMode = ConnectorExchangeMode.PLATFORM_INITIATED_PULL,
            subsetMapping = ConnectorSubsetMapping(
                inputFields = listOf(ConnectorFieldSelector(protocolClaimPath = "subject")),
                producedFields = listOf(ConnectorFieldSelector(canonicalFieldPath = "risk.score")),
            ),
            logicalContext = ConnectorLogicalContext(tenantId = "tenant-1"),
        ),
        ConnectorInvocationBinding(
            invocationBindingId = ConnectorInvocationBindingId("issuer-config-1:credential-request:hr-profile"),
            ownerSurface = ConnectorOwnerSurface.OID4VCI,
            ownerReference = "issuer-config-1",
            stage = ConnectorInvocationStage.OID4VCI_CREDENTIAL_REQUEST,
            role = ConnectorInvocationRole.ENRICHMENT_SOURCE,
            target = ConnectorInvocationTarget(routeId = ConnectorRouteId("hr-profile-route")),
            exchangeMode = ConnectorExchangeMode.PLATFORM_INITIATED_PULL,
            subsetMapping = ConnectorSubsetMapping(
                inputFields = listOf(ConnectorFieldSelector(connectorField = "employee_id")),
                producedFields = listOf(
                    ConnectorFieldSelector(canonicalFieldPath = "employee.givenName"),
                    ConnectorFieldSelector(canonicalFieldPath = "employee.familyName"),
                    ConnectorFieldSelector(canonicalFieldPath = "employment.department"),
                ),
            ),
            logicalContext = ConnectorLogicalContext(tenantId = "tenant-1"),
        ),
        ConnectorInvocationBinding(
            invocationBindingId = ConnectorInvocationBindingId("issuer-config-1:deferred:refresh"),
            ownerSurface = ConnectorOwnerSurface.OID4VCI,
            ownerReference = "issuer-config-1",
            stage = ConnectorInvocationStage.OID4VCI_DEFERRED,
            role = ConnectorInvocationRole.ENRICHMENT_SOURCE,
            target = ConnectorInvocationTarget(routeId = ConnectorRouteId("deferred-refresh-route")),
            exchangeMode = ConnectorExchangeMode.PLATFORM_INITIATED_PULL,
            logicalContext = ConnectorLogicalContext(tenantId = "tenant-1"),
            executionPolicy = ConnectorInvocationExecutionPolicy(timing = ConnectorExecutionTiming.INLINE_OPTIONAL),
        ),
        ConnectorInvocationBinding(
            invocationBindingId = ConnectorInvocationBindingId("issuer-config-1:post-issuance:proof-vault"),
            ownerSurface = ConnectorOwnerSurface.OID4VCI,
            ownerReference = "issuer-config-1",
            stage = ConnectorInvocationStage.OID4VCI_POST_ISSUANCE,
            role = ConnectorInvocationRole.VAULT_RETENTION,
            target = ConnectorInvocationTarget(routeId = ConnectorRouteId("proof-vault-route")),
            exchangeMode = ConnectorExchangeMode.PLATFORM_INITIATED_PUSH,
            logicalContext = ConnectorLogicalContext(tenantId = "tenant-1"),
        ),
    ),
    claimsBindings = listOf(
        CredentialClaimsBinding(
            id = "EmployeeCredential",
            semanticAttributeSetRef = SemanticAttributeSetRef("acme-employee-badge-set"),
            consumedSources = mapOf(
                Oid4vciPipelinePhase.CREDENTIAL_REQUEST to listOf(AttributeProvenanceRef("external-http")),
            ),
        ),
    ),
    expectedInitialConnectorFields = setOf("employee_id"),
)
```

Offer creation can seed connector fields so sources can resolve data before or during
the wallet credential request:

```http
POST /api/oid4vci/v1/instances/{instanceId}/backend/credential/offers
Authorization: Bearer <issuer-backend access token>
Content-Type: application/json
```

```json
{
  "credential_configuration_ids": ["EmployeeCredential"],
  "correlation_id": "employee-2026-000931",
  "grants": { "authorization_code": {} },
  "initial_connector_fields": {
    "employee_id": "E-100042"
  }
}
```

The resulting OID4VCI session stores the lifecycle correlation id returned by
the hook. Offer creation can run `OID4VCI_START`, `OID4VCI_AUTHORIZATION`,
or `OID4VCI_PRE_AUTHORIZED`; token handling runs `OID4VCI_TOKEN`; credential
requests run `OID4VCI_CREDENTIAL_REQUEST`, `OID4VCI_PRE_ISSUE`, and
`OID4VCI_POST_ISSUANCE`; deferred issuance runs `OID4VCI_DEFERRED`,
`OID4VCI_PRE_ISSUE`, and `OID4VCI_POST_ISSUANCE`; notification receipts run
`OID4VCI_NOTIFICATION_RECEIPT`. Each phase uses the same correlation id and
accumulated field bag, so later stages can consume fields produced by earlier
connector invocations.

---

## Per-Credential Issuance Policy

### Config namespace

```
sphereon.oid4vci.issuer.credentials.<credentialConfigurationId>.*
```

Each credential configuration ID can have its own policy. When no policy is configured, safe defaults apply (IAE disabled, all grants allowed).

### Interactive Authorization

OID4VCI 1.1 Interactive Authorization is configured on the credential configuration itself (its `interactiveAuthorization` settings in the platform-config API and the admin console): the verifier instance and the DCQL query bound to it that the wallet must answer before issuance. The authorization server serving the credential reads it from the issuers bound to it, needs the `iae` feature and a configured issuer, and asks that verifier for the presentation request at `<issuer>/iae`. Every credential query in that DCQL query must require cryptographic holder binding.

### Grant Types

The credential-offer grants are part of the issuer's credential configuration (the platform-config credential settings and the admin console's Grants tab). They are read from the issuer's own namespace, `credentials.[<id>].grants.*`, falling back to its `credentialDefaults.grants.*`.

| Property | Type | Default | Description |
|---|---|---|---|
| `grants.preAuthorizedCode.enabled` | Boolean | `true` | Whether the `urn:ietf:params:oauth:grant-type:pre-authorized_code` grant is permitted. |
| `grants.preAuthorizedCode.txCode.enabled` | Boolean | `false` | Whether a transaction code (PIN) is required for the pre-authorized code grant. The issuer generates the code and communicates it out of band. |
| `grants.authorizationCode.enabled` | Boolean | `true` | Whether the `authorization_code` grant is permitted. |

The retired keys `grants.pre-authorized-code.allowed`, `grants.pre-authorized-code.tx-code-required` and `grants.authorization-code.allowed` under `oid4vci.issuer.credentials.[<id>]` are refused: a credential that still sets them fails instead of being judged against the defaults.

### Nonce

| Property | Type | Default | Description |
|---|---|---|---|
| `nonce.ttl-seconds` | Long | `300` | Lifetime of `c_nonce` values in seconds. The wallet must use the nonce within this window. |

### Deferred Issuance

| Property | Type | Default | Description |
|---|---|---|---|
| `deferred.retry-interval-seconds` | Int | `5` | The `interval` value returned in deferred credential responses, telling the wallet how long to wait between polling attempts (in seconds). |

### Credential Response Encryption

| Property | Type | Default | Description |
|---|---|---|---|
| `encryption.response-required` | Boolean | `false` | Whether the wallet must include `credential_response_encryption` in the credential request. When `true`, unencrypted requests are rejected. |

### Configuration Examples

#### YAML

```yaml
sphereon:
  oid4vci:
    issuer:
      credentials:
        # University degree — requires presenting a national ID via IAE
        UniversityDegreeCredential:
          iae:
            enabled: true
            interaction-type: urn:openid:dcp:ia:openid4vp_presentation
            dcql-query-id: national-id-presentation
          grants:
            pre-authorized-code:
              allowed: true
              tx-code-required: true
            authorization-code:
              allowed: true
          nonce:
            ttl-seconds: 600
          deferred:
            retry-interval-seconds: 10

        # Membership card — simple pre-auth flow, no IAE
        MembershipCard:
          iae:
            enabled: false
          grants:
            pre-authorized-code:
              allowed: true
            authorization-code:
              allowed: false

        # Government PID — web-based identity verification
        GovernmentPID:
          iae:
            enabled: true
            interaction-type: urn:openid:dcp:ia:auth_via_web
          grants:
            pre-authorized-code:
              allowed: false
            authorization-code:
              allowed: true
          encryption:
            response-required: true
```

#### Environment Variables

```bash
# University degree with IAE
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_IAE_ENABLED=true
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_IAE_INTERACTION_TYPE=urn:openid:dcp:ia:openid4vp_presentation
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_IAE_DCQL_QUERY_ID=national-id-presentation
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_GRANTS_PRE_AUTHORIZED_CODE_ALLOWED=true
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_UNIVERSITYDEGREE_GRANTS_PRE_AUTHORIZED_CODE_TX_CODE_REQUIRED=true

# Membership card — no IAE, pre-auth only
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_IAE_ENABLED=false
SPHEREON_OID4VCI_ISSUER_CREDENTIALS_MEMBERSHIPCARD_GRANTS_AUTHORIZATION_CODE_ALLOWED=false
```

### How Policy Is Evaluated

**At offer creation** (`CreateCredentialOfferCommand`):
- For each `credentialConfigurationId` in the offer, the policy is resolved
- If the requested grant type is not allowed by policy, the offer creation fails with an error
- `txCodeRequired` determines whether a `tx_code` object is included in the offer

**At IAE request** (`HandleIaeInitialRequestCommand`):
- The `credential_configuration_id` is extracted from `authorization_details`
- Policy determines whether IAE is needed and which interaction type to use
- The `dcqlQueryId` selects which DCQL query to send in the VP presentation request

**At credential request** (`HandleCredentialRequestCommand`):
- Policy can be used to enforce additional access control (assurance level, required claims)

---

## Client Configuration

### `Oid4vciClientConfig`

Controls wallet/client behavior during credential issuance flows.

| Property | Type | Default | Description |
|---|---|---|---|
| `clientId` | `String?` | _(none)_ | OAuth 2.0 client identifier. Null for anonymous pre-authorized code flows. |
| `preferredFormat` | `String?` | _(none)_ | Preferred credential format when the issuer supports multiple (`dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`). |
| `autoRequestNonce` | `Boolean` | `true` | When `true` and the issuer has a `nonce_endpoint`, the orchestrator automatically fetches a nonce before credential requests. |
| `defaultDeferredPollingInterval` | `Int` | `5` | Default polling interval in seconds for deferred credential retrieval, when the server doesn't specify one. |
| `maxDeferredPollingAttempts` | `Int` | `60` | Maximum number of in-process polling attempts before the `PollDeferredCredentialCommand` returns `Exhausted`. |

### Client Polling Behavior

The `PollDeferredCredentialCommand` runs an in-process loop:
1. Waits `interval` seconds (server-specified or `defaultDeferredPollingInterval`)
2. Polls the deferred credential endpoint
3. If credential ready → returns `Ready` result
4. If still pending → server may update `interval` and `transaction_id`
5. After `maxDeferredPollingAttempts` → returns `Exhausted` result (not an error)

For long-lived deferred issuance (hours/days), EDK can call the command from a persistent background job with a higher `maxAttempts`.

---

## Spec References

| Config area | OID4VCI spec section |
|---|---|
| Issuer metadata | 1.1 Section 13.2 |
| `signed_metadata` | 1.1 Section 13.2 (JWT field) |
| Credential offer grants | 1.1 Section 4 |
| Transaction code (`tx_code`) | 1.1 Section 4 |
| IAE interaction types | 1.1 Section 6 |
| Nonce endpoint | 1.1 Section 8 |
| Deferred credential | 1.1 Section 10 |
| Credential response encryption | 1.1 Section 11 |
