# Security model

This document describes what the package checks, what it leaves to the app, and the limits it enforces. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

Treat all of the following as untrusted:
- QR codes;
- `.smart-health-card` files;
- SHL links;
- manifests and their file contents;
- issuer JWKS and revocation lists fetched over the network.

The package defends against:

| Threat | Mitigation |
| --- | --- |
| Forged or tampered card | The signature is verified over the exact received bytes. The header `alg` must match the key type. |
| Self-signed "issuer" | `issuerTrust` comes only from the app-supplied `TrustedIssuerRegistry`. A key fetched from `iss` proves consistency, not trust. |
| Algorithm substitution / downgrade | SHC 1.x accepts ES256 only. SHC2 uses per-context allow-lists (linked records and hash buckets accept ML-DSA-65 only). Unknown `alg` values are rejected. |
| Expired, not-yet-valid, or revoked card | `exp`/`nbf` are checked with a 5-minute skew for `nbf`. CRLs (`rid`, `crlVersion`, `ctr`) are checked when the issuer key declares them. |
| Decompression bomb | Inflation is bounded: 1 MiB for SHC, 32 MiB for SHL. HTTP responses are capped at 64 MiB. |
| Malformed encodings | Strict base64url and numeric decoding with range checks. Canonical ULEB128 is required in SHC2. FHIR decoding uses the FHIRModels depth limit. |
| Network downgrade / redirection | JWKS, manifest, location, and CRL URLs must be https. Redirects are not followed by default. |
| Stale SHL `location` URLs | Refused more than one hour after the manifest request. |
| SHL brute force | Passcode failures surface `remainingAttempts`, and `429` surfaces `Retry-After`. Apps should honor both. |
| SHC2 evidence rollback | `SHC2EvidenceStore` keeps per-issuer high-water marks and rejects older snapshots. |
| SHC2 linked-record swapping | `bind_kind 1` must equal SHA-256 of the scanned card body. Otherwise the result is `.signedButNotForThisCard`. |
| Codec attack surface (SHC2) | Bodies are decoded only after authentication succeeds. |

## What the app is responsible for

- **Choosing whom to trust.** Load a directory snapshot, for example the VCI directory, into `TrustedIssuerRegistry` or `TrustManager`, and keep it current. With an empty registry, every card is `.untrusted`.
- **Deciding on a network policy.** Pass `keyProvider: nil` to verify fully offline against snapshot keys. Supply your own `HTTPClient` for pinning or proxies.
- **Enabling revocation.** `HealthCardVerifier` checks revocation only when given a `revocationProvider`. `isValid` treats `.unavailable` and `.notChecked` as *not revoked*. If you need a hard failure, check `revocation` yourself.
- **Presenting results honestly.**
  - Show unsigned SHL FHIR content (`.fhirResource`) as unverified.
  - Show `.signedButNotForThisCard` as "signed by *issuer*, but not issued for this card".
  - Show unsupported SHC2 algorithms as a caution, not as a forgery.
- **Protecting data at rest.** The package does not persist health data. Apps that store cards or SHL keys should use Data Protection or the Keychain.
- **Logging.** The package logs through `OSLog` (subsystem `com.mtnlotus.SMARTHealthCard`) and does not log PHI at public privacy levels. Review your own logging of payloads.

## Defaults

| Setting | Default | Where |
| --- | --- | --- |
| Clock skew for `nbf` | 300 s | `HealthCardVerifier.clockSkew` |
| `kid` must equal the RFC 7638 thumbprint | on | `HealthCardVerifier.requireThumbprintKeyID` |
| SHC payload inflate limit | 1 MiB | `DecompressionLimit.healthCard` |
| SHL file inflate limit | 32 MiB | `DecompressionLimit.healthLink` |
| HTTP response cap / timeout / redirects | 64 MiB / 15 s / off | `URLSessionHTTPClient` |
| JWKS cache lifetime | 24 h | `RemoteKeyProvider(cacheLifetime:)` |
| SHL `location` lifetime | 1 h | `HealthLinkResolver.locationLifetime` |
| SHC2 algorithms (QR / linked / bucket) | {ML-DSA-65, ES384} / {ML-DSA-65} / {ML-DSA-65} | `SHC2Verifier` |
| SHC2 key candidates tried | 4 | `SHC2Verifier.maxKeyCandidates` |
| SHC2 online hash lookup | off | `SHC2Verifier.hashListLookup` |

## Known limitations

- QR code images for SHC2 digits use a single encoding mode. Core Image cannot mix byte and numeric modes, so the images are larger than optimal.
- The SHC2 `fhir` (MKV1) and WebAssembly codecs, and `SHC2DIF1` incremental evidence, are not implemented.
- `ML-DSA-65` support requires OS 26. Running on earlier OS versions is not supported.
