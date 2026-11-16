/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.openid.oid4vci.integration

/**
 * `VerifiableCredential` as both bundled VCDM contexts define it: the VCDM 1.1 context
 * (`https://www.w3.org/2018/credentials/v1`) and the VCDM 2.0 context
 * (`https://www.w3.org/ns/credentials/v2`) map the term to this same IRI.
 */
const val VERIFIABLE_CREDENTIAL_TYPE_IRI: String = "https://www.w3.org/2018/credentials#VerifiableCredential"

/**
 * One OpenID4VP 1.0 Appendix B.1.1 `type_values` alternative for a test credential typed
 * `["VerifiableCredential", testType]` under the bundled VCDM 1.1 or 2.0 context (optionally with the
 * Data Integrity context). `type_values` carry the types after the credential's `@context` is applied.
 * `VerifiableCredential` expands to [VERIFIABLE_CREDENTIAL_TYPE_IRI]. Neither bundled VCDM context
 * declares `@vocab`, and the test types are not defined by any context the test credentials carry, so
 * JSON-LD expansion keeps such a type exactly as written; it is listed unchanged.
 */
fun expandedTestTypeValues(testType: String): List<String> = listOf(VERIFIABLE_CREDENTIAL_TYPE_IRI, testType)
