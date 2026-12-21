# Testing

The package uses [Swift Testing](https://developer.apple.com/documentation/testing/). There are two test targets, and neither makes network calls.

## Running

```sh
# Command line. Needs Xcode's toolchain, because Command Line Tools lacks the Testing macros.
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --enable-code-coverage

# A single suite
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --filter HealthLinkResolverTests
```

In Xcode, open the package and run the `SMARTHealthCard-Package` scheme. Its test plan, `.swiftpm/SMARTHealthCard.xctestplan`, includes both targets. Run on an iOS 26+ simulator or on a Mac running macOS 26+.

## Targets

| Target | Covers |
| --- | --- |
| `SMARTHealthCardTests` | JOSE primitives, JWK thumbprints, JWS/JWE, numeric QR, verifier policy, revocation, payload and set, model and trust manager, SHL payload, manifest, and resolver, key providers |
| `SHC2Tests` | Transport, framing, signed and hash-listed cards, evidence snapshots, linked-record binding, official vectors |

## Fixtures and interop

The goal is to test against data this package did not produce.

- `TestData/example-00-*`: the SMART Health Cards specification's example card at every stage (FHIR bundle → payload → JWS → file → numeric QR). The example signature is verified offline with `issuer.jwks.private.json`.
- `TestData/shlink-ips*.txt`, `shl-payload-ips.json`, `IPS_IG-bundle-01-enc.txt`: SHL examples. The JWE decrypts to `IPS_IG-bundle-01.json`.
- `TestData/vci-directory.json`: a minimal VCI-format directory containing the example issuer.
- `SHC2Tests/Vectors`: the official shc2-poc vectors at the pinned commit. This includes ES384 and ML-DSA-65 signatures generated independently with Python `cryptography`. All keys are disposable test keys.

## Test doubles

- `MockHTTPClient` (core) and `MockHTTP` (SHC2) are actors. Each holds a URL → response map and records the requested URLs. Tests use them to assert that *no* request was made when a link should have been refused early.
- `StaticKeyProvider` provides keys without any network.
- `HealthLinkResolver.now` and the verifier's `at:` date parameters make expiry tests deterministic.
- `PrivateSigningKey.generate(_:)`, `JWS.sign`, `JWE.encrypt`, and `SHC2Verifier.sign` build fresh signed fixtures for negative tests (tampering, wrong key, wrong `alg`).

## Conventions

- One `@Suite` per component. Prefer parameterized `@Test(arguments:)` over loops when testing a list of cases.
- Use `#require` for preconditions. Hoist `try` out of `#expect` expressions.
- Every new policy check needs a passing test *and* a refusal test.
- When adding a spec fixture, record where it came from in the test or in a `SOURCE.md`.
