# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The `SMARTHealthCard` product follows [Semantic Versioning](https://semver.org/). `SHC2` is experimental and exempt.

## [Unreleased]

### Added
- `HealthCardVerifier`: full SHC 1.x verification. It reports signature, issuer trust, validity period, revocation (CRL), and conformance issues separately.
- SMART Health Links:
  - `HealthLink` (parse and generate, viewer URLs, QR level M);
  - `HealthLinkPayload` validation;
  - `HealthLinkManifest`;
  - `HealthLinkResolver` (manifest and `U` flows, passcodes, typed HTTP errors, location lifetime, JWE decryption).
- JOSE:
  - algorithm-agile `JWS` (ES256, ES384, ML-DSA-65);
  - `JWE` (`dir` + `A256GCM`);
  - EC and RFC 9964 `AKP` JWKs with RFC 7638 thumbprints;
  - `JWKSet` that keeps working when it contains unsupported keys.
- `TrustedIssuerRegistry`, `IssuerKeyProvider` (`StaticKeyProvider`, `RemoteKeyProvider`), `RevocationListProvider`.
- `HTTPClient` abstraction with a hardened `URLSessionHTTPClient`.
- Chunked `shc:/C/N/` numeric QR decoding.
- **Experimental** `SHC2` product implementing the post-quantum proposal at `jmandel/shc2-poc@8ade575`.
- Swift Testing suites for both products, using spec fixtures and the official SHC2 vectors.
- `doc/` architecture, design, security, SHC2, and testing documentation.

### Changed
- Requires iOS 26 / macOS 26, Swift 6.2 tools, and Swift 6 language mode.
- FHIRModels updated to 0.9.4 (`Sendable` structs). FHIR resources are now `any Resource`.
- `HealthCardModel` and `TrustManager` are `@MainActor @Observable`. Verification runs in one cancellable task. All credentials in a file are loaded.
- `HealthCardModel.qrCodeImage` is now a `CGImage` (works on both platforms).
- `JWS` exposes decoded `header`, `payload`, and `signature` (`Data`), alongside the original segments.
- `TrustManager.addIssuerDirectories(fileNames:)` is now `async throws`.
- `HealthLinkManifest.File.lastUpdated` is a `String`. Use `lastUpdatedDate` for a `Date`.
- Errors use typed throws (`HealthCardError`, `HealthLinkError`, `JOSEError`, `TrustError`).

### Deprecated
- `HealthCardModel.heathCardSet`. Use `healthCardSet`.

### Fixed
- Cards were not verified on load, and verification results were cached per issuer.
- A stale verification could overwrite state after `clear()`.
- A valid signature from any key at `iss` was treated as "verified" without checking issuer trust.
- Unbounded decompression of untrusted payloads.
- Numeric QR decoding silently dropped invalid digit pairs.
- `try!` and silent failures when loading issuer directories.
- Build failure on macOS caused by `UIImage`.
- One malformed entry rejected an entire issuer directory. The VCI directory publishes `crlVersion` as the string `"1"` for one issuer, so none of its 650 issuers loaded. Now:
  - `JWK` accepts `crlVersion` as an integer or a numeric string. Any other value rejects the key, so revocation checking is never silently dropped.
  - `IssuerInfo` decodes keys individually, as `JWKSet` does, dropping only a malformed key.
  - `IssuerDirectorySnapshot` decodes issuers individually and skips a malformed one. A skipped issuer is not trusted. `skippedIssuerCount` reports how many were skipped, and `TrustManager` logs a warning.
