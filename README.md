# SMART Health Cards & Links for Swift

Read and verify [SMART Health Cards](https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html), and resolve [SMART Health Links](https://hl7.org/fhir/uv/smart-health-cards-and-links/links-specification.html). Both follow HL7 SMART Health Cards and Links IG v1.0.0 (STU1). An experimental module adds the post-quantum **SHC2** proposal.

- **Requirements:** iOS 26 / macOS 26 (for CryptoKit ML-DSA), Swift 6.2.
- **Dependencies:** [FHIRModels](https://github.com/apple/FHIRModels) 0.9.4+ (`Sendable` FHIR R4 structs). All cryptography uses CryptoKit; no third-party JOSE library is used.

## Products

| Product | Contents |
| --- | --- |
| `SMARTHealthCard` | JOSE (JWS, JWE `dir`/`A256GCM`, EC and AKP JWKs), SHC 1.x verification, revocation, trust directories, SMART Health Links, and the `HealthCardModel` UI model |
| `SHC2` | **Experimental.** SHC2 transport, framing, ML-DSA-65/ES384 signed cards, hash-listed cards and evidence, and bound linked records |

## Verifying a SMART Health Card

```swift
import SMARTHealthCard

let snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: vciSnapshotData)
let verifier = HealthCardVerifier(registry: TrustedIssuerRegistry(snapshot: snapshot),
                                  keyProvider: RemoteKeyProvider(),           // nil = no network
                                  revocationProvider: RemoteRevocationListProvider())

let result = try await verifier.verify(qrCode: "shc:/5676290952...")
if result.isValid {
    let resources = result.payload.fhirResources      // [any ModelsR4.Resource]
}
```

`HealthCardVerification` reports each concern separately:

| Property | Values |
| --- | --- |
| `signature` | `.valid`, `.invalid`, `.keyNotFound`, `.keyUnavailable` |
| `issuerTrust` | `.trusted(name:)` (issuer is in your directory) or `.untrusted`. A valid signature alone only proves the card came from *some* key published at `iss`. |
| `validity` | `exp` / `nbf` checks, with clock skew allowed |
| `revocation` | `rid` checked against the issuer CRL, when the key has a `crlVersion` |
| `issues` | Spec violations: `alg`/`zip`/`kid`, https `iss`, `vc.type`, bundle type, and kid must equal the RFC 7638 thumbprint |

`isValid` requires a valid signature, a trusted issuer, a current validity period, no conformance issues, and a revocation status other than `.revoked`. Keys are cached; verification results are not. See [doc/Security.md](doc/Security.md) for the full trust model.

For SwiftUI apps, `HealthCardModel` (`@MainActor @Observable`) parses input synchronously, verifies it asynchronously, and cancels stale work. It loads every credential in a `.smart-health-card` file, not just the first.

## Resolving a SMART Health Link

```swift
let link = try HealthLink(uri: scannedText)            // "shlink:/..." or "https://viewer#shlink:/..."
let resolution = try await HealthLinkResolver().resolve(link, recipient: "Example Clinic", passcode: passcode)
for file in resolution.files {
    switch file.content {
    case .healthCards(let set): _ = try await verifier.verify(set)
    case .fhirResource(let resource): _ = resource        // unsigned FHIR
    case .apiAccess, .shc2, .other: break
    }
}
```

The resolver makes no request when the link is expired, the key is malformed, the URL is not https, a `P` link has no passcode, or the version is unsupported. It handles `U` (direct file) and manifest flows. Errors are typed: `401` (with `remainingAttempts`), `404`, and `429` (with `Retry-After`). Location URLs older than one hour are refused. Decompression is size-limited. QR codes use error correction level M.

## SHC2 (experimental)

`SHC2` implements Josh Mandel's ["SHC2" proposal](https://github.com/jmandel/shc2-poc), pinned to commit `8ade575c67ee163c1b86706a71b91e6e5f2dfbd7` (2026-12-13). The wire format may change; re-pin and re-run the vectors in `Tests/SHC2Tests/Vectors` when updating.

Supported:

- `shc2:/` digit and `shc2:/b/` link transports, the 2-byte check, and refusal of every reserved tag.
- Signed cards with ML-DSA-65 (`alg_id` 1) or ES384 (`alg_id` 4), using `iss-kid` or `key-hint` key references. Keys may be JWKS `AKP` (RFC 9964) or EC P-384.
- Reader policy: QR cards accept ML-DSA-65 and ES384; linked records and hash-list buckets accept ML-DSA-65 only.
- Hash-listed cards: offline `SHC2FUL1` evidence snapshots (`SHC2EvidenceStore`, with rollback protection), or opt-in online bucket lookup.
- Linked records bound to the scanned card body. Results are `.boundToCard` or `.signedButNotForThisCard`.
- The built-in `raw` codec.

Not yet supported: the `fhir` (MKV1 Pack) codec, WebAssembly codecs (register them with `SHC2CodecRegistry`), and `SHC2DIF1` incremental evidence. Cards that use these are still authenticated; their contents are reported as an unsupported codec.

## Documentation

See [`doc/`](doc/README.md): [Architecture](doc/Architecture.md), [Design decisions](doc/DesignDecisions.md), [Security model](doc/Security.md), [SHC2](doc/SHC2.md), [Testing](doc/Testing.md). Contributions are welcome. See [CONTRIBUTING](CONTRIBUTING.md) and [SECURITY](SECURITY.md).

## Testing

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --enable-code-coverage
```

The tests use spec fixtures in `Tests/SMARTHealthCardTests/TestData` and the official SHC2 vectors. They include independently generated ES384 and ML-DSA-65 signatures. All network access is mocked.

## Attribution

Parts of `Sources/SMARTHealthCard/JOSE` were adapted from the WWDC21 sample for session [10089: Explore Verifiable Health Records](https://developer.apple.com/wwdc21/10089/). See `JOSE/LICENSE.txt`.
