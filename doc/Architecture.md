# Architecture

This package reads and verifies **SMART Health Cards** (SHC 1.x). It also resolves **SMART Health Links** (SHL). Both follow the [HL7 SMART Health Cards and Links IG v1.0.0](https://hl7.org/fhir/uv/smart-health-cards-and-links/). A separate, experimental module implements the post-quantum **SHC2** proposal.

The package is a *receiver/verifier*. It includes signing and encryption helpers so the tests can build their own fixtures. It does not try to be an issuer platform.

## Packages and dependencies

```mermaid
graph LR
    App[Your app] --> SHC[SMARTHealthCard]
    App -. optional .-> SHC2[SHC2 - experimental]
    SHC2 --> SHC
    SHC --> R4[FHIRModels / ModelsR4]
    SHC --> CK[CryptoKit, Compression, CoreImage, OSLog]
    SHC2 --> CK
```

| Product | Stability | Depends on |
| --- | --- | --- |
| `SMARTHealthCard` | Stable API surface for SHC 1.x and SHL 1.0 | FHIRModels ≥ 0.9.4 and Apple system frameworks |
| `SHC2` | **Experimental.** Follows a moving proof of concept | `SMARTHealthCard` |

- **Platforms:** iOS 26+ and macOS 26+, because ML-DSA-65 in CryptoKit needs OS 26. Requires Swift 6.2 tools and Swift 6 language mode.
- **Third-party code:** none other than FHIRModels.

## Layers

`SMARTHealthCard` is organized as a set of layers. Each layer depends only on the layers below it.

```
┌──────────────────────────────────────────────────────────────┐
│ Model/        HealthCardModel, TrustManager (@MainActor UI)  │  SwiftUI-facing state
├──────────────────────────────────────────────────────────────┤
│ HealthCard/   HealthCardVerifier, payload, set, revocation   │  SHC 1.x policy
│ HealthLink/   HealthLink, payload, manifest, resolver        │  SHL 1.0 protocol
├──────────────────────────────────────────────────────────────┤
│ Trust/        TrustedIssuerRegistry, IssuerKeyProvider       │  Who is trusted, where keys come from
│ Networking/   HTTPClient                                     │  The only I/O seam
├──────────────────────────────────────────────────────────────┤
│ JOSE/         JWS, JWE, JWK, signing keys, base64url, DEFLATE│  Algorithm-agile crypto primitives
└──────────────────────────────────────────────────────────────┘
```

### `JOSE/`: cryptographic primitives

| Type | Responsibility |
| --- | --- |
| `Base64URL` | Strict, canonical base64url. Rejects padding, `+`/`/`, whitespace, and non-zero trailing bits. |
| `Data.rawDeflate()` / `rawInflate(maxBytes:)` | Raw DEFLATE (RFC 1951), as SHC `zip: "DEF"` requires. Inflation is always bounded (`DecompressionLimit`). |
| `SignatureAlgorithm` | `ES256`, `ES384`, `ML-DSA-65`, or `.other(String)`. Unknown values survive decoding and are rejected when verifying. |
| `PublicSigningKey` / `PrivateSigningKey` | Enums over CryptoKit `P256`, `P384`, and `MLDSA65`. The only place that calls CryptoKit signature APIs. |
| `JWK` / `JWKSet` | EC (P-256/P-384) and RFC 9964 `AKP` (ML-DSA) keys, with RFC 7638 thumbprints. `JWKSet` decodes each key on its own, so one unsupported key does not break the whole set. |
| `JWS` | Compact serialization. Keeps the original segments, so it verifies exactly the bytes it received. Verification requires the header `alg` to match the key. |
| `JWE` | Compact `dir` + `A256GCM` only (what SHL uses), with optional `zip`. The AAD is the protected header segment. |

### `Trust/` and `Networking/`: trust and I/O

- **`HTTPClient`** is a one-method protocol (`send(_:) -> (Data, HTTPURLResponse)`). Every network request in both modules goes through it. Tests inject mocks, and apps can inject their own client (for example, a pinned session).
- **`URLSessionHTTPClient`**, the default client:
  - uses an ephemeral session;
  - caps response size (64 MiB by default);
  - times out after 15 s;
  - does **not** follow redirects by default.
- **`TrustedIssuerRegistry`** is an immutable, `Sendable` value built from VCI-style directory snapshots. It answers two questions: is this issuer trusted, and which keys did the directory publish for it? Directory decoding is lenient per entry: a malformed issuer or key is skipped, not trusted, and the rest of the directory still loads (`IssuerDirectorySnapshot.skippedIssuerCount`).
- **`IssuerKeyProvider`** returns the JWKS for an issuer.
  - `StaticKeyProvider` works offline and for tests.
  - `RemoteKeyProvider` is an actor that fetches `<iss>/.well-known/jwks.json` over https only. It caches results for 24 h by default; call `clearCache()` to reset.

### `HealthCard/`: SHC 1.x

```mermaid
sequenceDiagram
    participant C as Caller
    participant V as HealthCardVerifier
    participant R as TrustedIssuerRegistry
    participant K as IssuerKeyProvider
    participant L as RevocationListProvider
    C->>V: verify(qrCode:)
    V->>V: SHCNumeric.decode → JWS (bounded inflate)
    V->>V: decode payload, collect ConformanceIssues
    V->>R: keys(for: iss) matching kid
    alt not in snapshot
        V->>K: keySet(for: iss)
    end
    V->>V: verify ES256 signature, thumbprint == kid
    V->>R: issuer trusted?
    V->>V: nbf / exp (with clock skew)
    opt signature valid, rid present, key has crlVersion
        V->>L: revocationList(iss, kid, minimumVersion)
    end
    V-->>C: HealthCardVerification
```

- `HealthCardVerifier` is a `Sendable` struct with no mutable state. All caching lives in the injected providers.
- It throws **only** when the input is not a health card at all: bad encoding, an undecodable payload, or a size limit exceeded.
- Every other problem is reported in `HealthCardVerification`, so the UI can tell the difference between a forged card, an expired card, and a card from an unknown issuer. See [Security model](Security.md).
- `SHCNumeric` handles the `shc:/` numeric QR encoding, including the deprecated multi-chunk form.
- `HealthCardSet` is the `.smart-health-card` file (`verifiableCredential: [String]`).

### `HealthLink/`: SHL 1.0

- `HealthLink` parses and creates `shlink:/…` URIs and viewer URLs (`https://viewer.example/#shlink:/…`), and renders QR codes at error-correction level M.
- `HealthLinkPayload` validates the link (https `url`, 32-byte key, label ≤ 80, `U` excludes `P`, `v == 1`).
- `HealthLinkResolver` runs the protocol:

```mermaid
flowchart TD
    A[HealthLink] --> B{validate, expired?, P without passcode?}
    B -- fail --> X[throw before any network I/O]
    B -- ok --> C{U flag?}
    C -- yes --> D[GET url?recipient=…]
    C -- no --> E[POST manifest: recipient, passcode, embeddedLengthMax]
    E --> F{HTTP status}
    F -- 401/404/429 --> Y[typed HealthLinkError]
    F -- 200 --> G[for each file: embedded or https location ≤ 1 h]
    D --> H[JWE decrypt, bounded inflate]
    G --> H
    H --> I[HealthLinkFile.Content: healthCards / fhirResource / apiAccess / shc2 / other]
```

The resolver only fetches and decrypts. It does **not** verify the health cards it returns. Pass `.healthCards` content to `HealthCardVerifier`, and `.shc2` content to `SHC2Verifier.verifyLinkedRecords`. Keeping the two separate lets apps apply one trust policy whether a card arrived by QR code or by link.

### `Model/`: SwiftUI state

- `HealthCardModel` is `@MainActor @Observable`, for apps that want a ready-made view model.
  - Setting an input (`numericSerialization`, `compactSerialization`, `healthCardSet`) parses it synchronously.
  - It then starts **one** tracked verification `Task`, tagged with a generation counter. A new input, or `clear()`, cancels the previous task, so stale results never land.
  - `waitForVerification()` exists for tests and previews.
- `TrustManager` is `@MainActor @Observable`. It wraps a `TrustedIssuerRegistry` and loads directory files from bundles, URLs, or `Data`, throwing on failure.
- `QRCode` produces a `CGImage`, which works on both platforms, plus PNG data.

## Concurrency model

- The package builds in Swift 6 language mode with complete concurrency checking. All public value types are `Sendable`.
- Shared mutable state lives in **actors**: `RemoteKeyProvider`, `RemoteRevocationListProvider`, and `SHC2EvidenceStore`.
- UI state lives on the **main actor**: `HealthCardModel` and `TrustManager`.
- Verifiers and resolvers are plain `Sendable` structs. They are cheap to copy and safe to call from any task.
- Errors use **typed throws** (`throws(HealthCardError)`, `throws(HealthLinkError)`, `throws(JOSEError)`, `throws(SHC2Error)`), so callers can switch over every case.

## The SHC2 module

See [SHC2.md](SHC2.md). Briefly:

- **Transport:** `SHC2Transport` decodes `shc2:/digits` and `shc2:/b/base64url`, and verifies the check bytes.
- **Framing:** `SHC2Card` parses the optional wrapper and the codec reference, with canonical ULEB128.
- **Authentication:** `SHC2Verifier` checks inline signatures, hash-list evidence, and linked-record binding.
- **Contents:** `SHC2CodecRegistry` decodes card bodies, and only after authentication succeeds.

It reuses `JWK`, `PublicSigningKey`, `IssuerKeyProvider`, and `HTTPClient` from the core module, and adds no dependencies.

## Source map

| Path | Contents |
| --- | --- |
| `Sources/SMARTHealthCard/JOSE` | Crypto primitives. `LICENSE.txt` covers the parts adapted from the Apple WWDC21 sample. |
| `Sources/SMARTHealthCard/Trust` | Registry, directories, key providers |
| `Sources/SMARTHealthCard/Networking` | `HTTPClient` |
| `Sources/SMARTHealthCard/HealthCard` | SHC 1.x |
| `Sources/SMARTHealthCard/HealthLink` | SHL 1.0 |
| `Sources/SMARTHealthCard/Model` | `@MainActor` UI models, QR rendering |
| `Sources/SHC2` | Experimental SHC2 |
| `Tests/SMARTHealthCardTests/TestData` | Spec fixtures (example card, IPS bundle, SHL payloads, JWE) |
| `Tests/SHC2Tests/Vectors` | Official shc2-poc vectors (see `SOURCE.md`) |
