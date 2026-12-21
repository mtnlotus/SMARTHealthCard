# SHC2 (experimental)

`SHC2` implements Josh Mandel's post-quantum proposal for SMART Health Cards ([jmandel/shc2-poc](https://github.com/jmandel/shc2-poc)). The proposal's rationale is in the post ["Post-quantum crypto will break SMART Health Cards. Here's how to fix it."](https://www.linkedin.com/pulse/post-quantum-crypto-break-smart-health-cards-its-josh-mandel-md-hynrc).

> **Pinned to** `8ade575c67ee163c1b86706a71b91e6e5f2dfbd7` (2026-12-13). The wire format may change. This product does not follow semantic versioning until the proposal stabilizes.

## Processing pipeline

```mermaid
flowchart LR
    T["text: shc2:/digits or shc2:/b/…"] --> TR[SHC2Transport<br/>decode + 2-byte check]
    TR --> F[SHC2Card<br/>wrapper + codec ref]
    F --> A{authentication}
    A -- unsigned --> D
    A -- signed --> S[signature over<br/>shc2-sig-v1 ∥ alg ∥ key_ref ∥ bind ∥ body]
    A -- hash-listed --> H[evidence store → optional online bucket]
    S --> D[SHC2CodecRegistry<br/>decode only if not failed]
    H --> D
    D --> R[SHC2Verification]
```

## Wire format summary

| Element | Encoding |
| --- | --- |
| QR digits | Blocks of 7 bytes → 17 digits. Tail lengths 1→3, 2→5, 3→8, 4→10, 5→13, 6→15. Over-range blocks are refused. |
| Link form | `shc2:/b/<canonical base64url>`, optionally after a viewer `#` |
| Check | The last 2 bytes are `SHA-256(preceding bytes)[0..2]` |
| Wrapper | `0x80 0x00 0x01` = hash-listed (`iss`, 16-byte salt). `0x80 0x00 0x02` = signed (`alg_id`, `key_ref`, `bind`, ULEB `sig_len`, `sig`). |
| Codec ref | Canonical ULEB128. `1` = raw, `2` = fhir. `0x00` + 32 bytes = hash-addressed (WASM). 120–127 are reserved. |
| `alg_id` | `1` ML-DSA-65 and `4` ES384 are active. `2` (ES256) and `3` (Ed25519) are reserved and refused. |
| `key_ref` | `iss-kid` = issuer + `SHA-256(kid)[0..8]`. `key-hint` = `SHA-256(raw public key)[0..8]`. |
| `bind` | none, or kind `1` + SHA-256 of the bound card body |
| Hash-list digest | `SHA-256("shc2-hash-v1\0" ∥ salt ∥ body)` |

## Public API

| Type | Purpose |
| --- | --- |
| `SHC2Transport` | `cardBytes(from:)`, `qrText(for:viewerPrefix:)`, `linkText(for:viewerPrefix:)` |
| `SHC2Card`, `SHC2CardBody`, `SHC2Authentication` | Parsed framing. `SHC2Card.encode` builds cards. |
| `SHC2Verifier` | `verify(text:)`, `verify(_:)`, `verifyLinkedRecord(_:scannedCard:)`, `verifyLinkedRecords(in:scannedCard:)`. `sign(...)` is for tests and issuers. |
| `SHC2Verification` | `auth`, `binding`, `issuer`, `isIssuerTrusted`, `contents`, `contentsError` |
| `SHC2EvidenceStore` | An actor holding provisioned issuer keys and installed `SHC2FUL1` snapshots, with rollback protection |
| `SHC2HashListLookup` | Opt-in online bucket fetch (`https://<iss>/.well-known/shc2-hashes/<prefix>.json`) |
| `SHC2CodecRegistry`, `SHC2Codec` | Plug-in point for additional codecs |

## Example

```swift
import SHC2

var verifier = SHC2Verifier(trustedIssuers: ["issuer.example.org"])
verifier.evidenceStore = evidenceStore          // optional, for hash-listed cards

let result = try await verifier.verify(text: scanned)
if result.auth.isAuthenticated, result.isIssuerTrusted, let link = result.contents?.healthLink {
    let resolution = try await HealthLinkResolver().resolve(link, recipient: "Example Clinic")
    let records = try await verifier.verifyLinkedRecords(in: resolution, scannedCard: result.card)
    for case .success(let record) in records where record.binding == .boundToCard {
        // signed by the issuer and bound to this card
    }
}
```

## Not implemented

- The `fhir` codec (MKV1 packs) and hash-addressed WebAssembly codecs. Cards that use them still authenticate, and `contentsError` reports "Unsupported codec".
- `SHC2DIF1` incremental evidence diffs. Install full `SHC2FUL1` snapshots instead.
- Mixed-mode QR generation.

## Updating the pin

1. Choose a new shc2-poc commit, and read its `spec/` changes.
2. Copy `spec/vectors/*.json` into `Tests/SHC2Tests/Vectors/`, and update `SOURCE.md`.
3. Update the commit hash in this file, `README.md`, and `CHANGELOG.md`.
4. Run `swift test --filter SHC2Tests`, then fix differences in the transport, framing, or auth code.
