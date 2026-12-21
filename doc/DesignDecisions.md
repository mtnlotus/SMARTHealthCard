# Design decisions

Short records of the decisions that shape this package and why they were made. Add a new entry rather than rewriting an old one.

## D1. Implement JOSE in-house on CryptoKit

**Decision.** Implement the small JOSE subset these specs need (JWS compact, JWE `dir`/`A256GCM`, EC and AKP JWKs) directly on CryptoKit. Do not depend on a general JOSE library.

**Why.**
- There is no maintained Swift SMART Health Cards library. The reference implementations are TypeScript.
- SHC uses a non-standard JWS header (`zip: "DEF"`) with raw DEFLATE. General JOSE libraries reject it or don't support it.
- SHC2's signed and hash-listed cards are a custom binary format, not JWS or COSE. No JOSE library would parse them.
- From OS 26, CryptoKit provides every algorithm needed: P-256, P-384, ML-DSA-65, AES-GCM, and SHA-2.
- The result is a small audit surface and no supply-chain dependency for a security-critical path.

**Trade-off.** We own the correctness of parsing. This is mitigated by:
- strict decoding;
- requiring the header `alg` to match the key;
- interop tests against spec fixtures and independently generated signatures (see [Testing](Testing.md)).

## D2. Algorithm agility, enforced by policy at the verifier

**Decision.** `JWS`, `JWK`, and `PublicSigningKey` support ES256, ES384, and ML-DSA-65. *Which* algorithms are accepted is decided by the verifiers:
- `HealthCardVerifier` accepts ES256 only, as SHC 1.x requires.
- `SHC2Verifier` has an allow-list for each context.

**Why.** This prepares for post-quantum migration without loosening SHC 1.x. It also prevents algorithm-substitution attacks: a key never verifies a signature made with a different `alg`.

## D3. Report signature validity and issuer trust separately

**Decision.** `HealthCardVerification` reports `signature`, `issuerTrust`, `validity`, `revocation`, and `issues` as separate fields. `isValid` combines them.

**Why.** The previous implementation treated "a key fetched from the card's own `iss` verified it" as "verified". Anyone can host a JWKS, so that only proves self-consistency. Apps need to show different messages for:
- a card that is forged;
- a card from an unknown issuer;
- a card that has expired.

## D4. Verifiers report; they throw only for non-cards

**Decision.** Verification methods throw only when the input cannot be read as a card. Every policy failure is a value in the result.

**Why.** UIs can always show *something* about the card, such as the issuer name or an expiry date, alongside the warning. It also makes tests and logging straightforward.

## D5. All network I/O goes through an injectable `HTTPClient`

**Decision.** Use one protocol seam. The default client is ephemeral, does not follow redirects, and caps response size.

**Why.**
- Tests run with no network access.
- Apps can add certificate pinning, proxies, or auditing.
- Redirects are off because spec-defined URLs (JWKS, manifest, `location`) must be https. Following redirects silently could downgrade the connection or leak a link to another host.

## D6. Bounded decompression everywhere

**Decision.** Every inflate call takes a maximum size: 1 MiB for SHC payloads and 32 MiB for SHL files.

**Why.** SHC payloads arrive from untrusted QR codes and files. A few hundred compressed bytes can expand to gigabytes.

## D7. Breaking API changes allowed for the 1.0 hardening

**Decision.** Rename and retype where correctness required it:
- `qrCodeImage` is now `CGImage`;
- `JWS` exposes decoded `Data`;
- typed throws;
- `@MainActor` models.

Keep deprecated aliases where they were cheap, such as `heathCardSet`.

**Why.** It is better to break once before an open-source 1.0 than to keep unsafe or platform-specific APIs. See [CHANGELOG](../CHANGELOG.md).

## D8. SHC2 is a separate, experimental product pinned to a commit

**Decision.** Put SHC2 in its own target, `SHC2`, pinned to `jmandel/shc2-poc@8ade575`, with that commit's vectors copied into the repository.

**Why.** The proposal is a proof of concept whose wire format can change. Separating it keeps `SMARTHealthCard` stable for production apps, and lets SHC2 be upgraded (re-pin, re-copy vectors, re-run tests) without affecting SHC 1.x users.

## D9. Authenticate before decoding

**Decision.** For SHC2, authentication always finishes before any codec runs. Cards that fail authentication are never decoded.

**Why.** Codecs, especially future WebAssembly codecs, are the largest attack surface. Running them only on authenticated input limits exposure. This also follows the proposal's own processing order.

## D10. Online hash-list lookup is opt-in

**Decision.** `SHC2Verifier.hashListLookup` is `nil` by default. Offline `SHC2FUL1` evidence is preferred.

**Why.** An online bucket lookup reveals a prefix of the card's digest to the issuer, which is a privacy leak. Offline evidence avoids it.

## D11. The resolver doesn't verify

**Decision.** `HealthLinkResolver` returns decrypted, typed content. Signature verification is a separate step that uses the same verifier as QR scanning.

**Why.** It gives one trust policy and one code path, whichever way a card arrived. It also lets apps show unsigned FHIR content (which SHL allows), clearly labelled as unverified.
