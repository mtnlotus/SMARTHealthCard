//
//  HealthCardVerifierTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct HealthCardVerifierTests {

	/// A verifier that trusts the test directory and never touches the network.
	func offlineVerifier() throws -> HealthCardVerifier {
		HealthCardVerifier(registry: try Fixtures.directoryRegistry(), keyProvider: nil)
	}

	@Test func specExampleIsValidWithTrustedDirectory() async throws {
		let result = try await offlineVerifier().verify(compactSerialization: Fixtures.exampleJWS())
		#expect(result.signature == .valid)
		#expect(result.issuerTrust == .trusted(name: "SMART Health Card Example Issuer"))
		#expect(result.validity == .valid)
		#expect(result.revocation == .notChecked)
		#expect(result.issues.isEmpty)
		#expect(result.isValid)
		#expect(result.payload.fhirResources.count == 4)
	}

	@Test func verifiesNumericQRAndFile() async throws {
		let verifier = try offlineVerifier()
		#expect(try await verifier.verify(qrCode: Fixtures.exampleQR()).isValid)

		let set = try HealthCardSet(fileData: Fixtures.data("example-00-e-file", "smart-health-card"))
		let results = try await verifier.verify(set)
		#expect(results.count == 1)
		#expect(results.allSatisfy { $0.isValid })
	}

	@Test func untrustedIssuerWithRemoteKey() async throws {
		let http = MockHTTPClient(["\(Fixtures.exampleIssuer)/.well-known/jwks.json": .json(try Fixtures.examplePublicKeySet())])
		let verifier = HealthCardVerifier(registry: TrustedIssuerRegistry(), keyProvider: RemoteKeyProvider(httpClient: http))
		let result = try await verifier.verify(compactSerialization: Fixtures.exampleJWS())
		#expect(result.signature == .valid)
		#expect(result.issuerTrust == .untrusted)
		#expect(result.isSignatureValid)
		#expect(!result.isValid)   // a valid signature alone isn't enough
	}

	@Test func remoteKeysAreCached() async throws {
		let url = "\(Fixtures.exampleIssuer)/.well-known/jwks.json"
		let http = MockHTTPClient([url: .json(try Fixtures.examplePublicKeySet())])
		let verifier = HealthCardVerifier(keyProvider: RemoteKeyProvider(httpClient: http))
		_ = try await verifier.verify(compactSerialization: Fixtures.exampleJWS())
		_ = try await verifier.verify(compactSerialization: Fixtures.exampleJWS())
		#expect(await http.requestedURLs == [url])
	}

	@Test func keyNotFoundAndKeyUnavailable() async throws {
		let otherKey = JWK(try PrivateSigningKey.generate(.es256).publicKey)
		let http = MockHTTPClient(["\(Fixtures.exampleIssuer)/.well-known/jwks.json": .json(JWKSet(keys: [otherKey]))])
		var result = try await HealthCardVerifier(keyProvider: RemoteKeyProvider(httpClient: http))
			.verify(compactSerialization: Fixtures.exampleJWS())
		#expect(result.signature == .keyNotFound)

		result = try await HealthCardVerifier(keyProvider: RemoteKeyProvider(httpClient: MockHTTPClient()))
			.verify(compactSerialization: Fixtures.exampleJWS())
		guard case .keyUnavailable = result.signature else {
			Issue.record("Expected keyUnavailable, got \(result.signature)")
			return
		}

		result = try await HealthCardVerifier(keyProvider: nil).verify(compactSerialization: Fixtures.exampleJWS())
		#expect(result.signature == .keyNotFound)
	}

	@Test func wrongSignerIsInvalid() async throws {
		// Signed by a different key but claiming the example kid.
		let forged = try Fixtures.signCard(Fixtures.examplePayload(), key: PrivateSigningKey.generate(.es256))
		let result = try await offlineVerifier().verify(forged)
		#expect(result.signature == .invalid)
		#expect(!result.isValid)
	}

	@Test func expiredAndNotYetValid() async throws {
		let now = Date(timeIntervalSince1970: 1_800_000_000)
		var payload = try Fixtures.examplePayload()
		payload["exp"] = now.timeIntervalSince1970 - 1
		var result = try await offlineVerifier().verify(try Fixtures.signCard(payload), at: now)
		#expect(result.validity == .expired(Date(timeIntervalSince1970: now.timeIntervalSince1970 - 1)))
		#expect(result.signature == .valid)
		#expect(!result.isValid)

		payload = try Fixtures.examplePayload()
		payload["nbf"] = now.timeIntervalSince1970 + 3600
		result = try await offlineVerifier().verify(try Fixtures.signCard(payload), at: now)
		#expect(result.validity == .notYetValid(Date(timeIntervalSince1970: now.timeIntervalSince1970 + 3600)))

		// Within the clock-skew allowance.
		payload["nbf"] = now.timeIntervalSince1970 + 60
		result = try await offlineVerifier().verify(try Fixtures.signCard(payload), at: now)
		#expect(result.validity == .valid)
	}

	@Test func conformanceIssues() async throws {
		var payload = try Fixtures.examplePayload()
		var vc = try #require(payload["vc"] as? [String: Any])
		vc["type"] = ["https://example.org#other"]
		payload["vc"] = vc
		var result = try await offlineVerifier().verify(try Fixtures.signCard(payload))
		#expect(result.issues == [.missingHealthCardType])
		#expect(!result.isValid)

		result = try await offlineVerifier().verify(try Fixtures.signCard(try Fixtures.examplePayload(), zip: nil))
		#expect(result.issues.contains(.missingCompression))

		payload = try Fixtures.examplePayload()
		payload["iss"] = "http://spec.smarthealth.cards/examples/issuer"
		result = try await offlineVerifier().verify(try Fixtures.signCard(payload))
		#expect(result.issues.contains(.invalidIssuerURL))
		#expect(result.signature == .keyNotFound)  // no key lookup for a non-https issuer

		let es384 = try JWS.sign(payload: JSONSerialization.data(withJSONObject: Fixtures.examplePayload()),
								 header: JWSHeader(alg: .es384, kid: Fixtures.exampleKid, zip: "DEF"),
								 key: PrivateSigningKey.generate(.es384))
		result = try await offlineVerifier().verify(es384)
		#expect(result.issues.contains(.unsupportedAlgorithm("ES384")))
		#expect(result.signature == .keyNotFound)
	}

	@Test func kidMustBeThumbprint() async throws {
		let key = try PrivateSigningKey.generate(.es256)
		var jwk = JWK(key.publicKey)
		jwk.kid = "not-a-thumbprint"
		var registry = TrustedIssuerRegistry()
		registry.add(IssuerInfo(issuer: TrustedIssuer(iss: Fixtures.exampleIssuer, name: "Test", isTrusted: true), keys: [jwk]))
		let jws = try Fixtures.signCard(Fixtures.examplePayload(), key: key, kid: "not-a-thumbprint")

		var verifier = HealthCardVerifier(registry: registry, keyProvider: nil)
		var result = try await verifier.verify(jws)
		#expect(result.signature == .valid)
		#expect(result.issues == [.keyIDNotThumbprint])

		verifier.requireThumbprintKeyID = false
		result = try await verifier.verify(jws)
		#expect(result.isValid)
	}

	@Test func publishedPrivateKeyIsAConformanceIssue() async throws {
		var registry = TrustedIssuerRegistry()
		registry.add(IssuerInfo(issuer: TrustedIssuer(iss: Fixtures.exampleIssuer, name: "Test", isTrusted: true),
								keys: [try Fixtures.exampleSigningJWK()]))  // includes "d"
		let result = try await HealthCardVerifier(registry: registry, keyProvider: nil)
			.verify(compactSerialization: Fixtures.exampleJWS())
		#expect(result.issues.contains(.invalidKey("Issuer key must be a public EC P-256 signing key")))
	}

	@Test func nonHealthCardPayloadThrows() async throws {
		let jws = try JWS.sign(payload: Data(#"{"hello":"world"}"#.utf8), header: JWSHeader(alg: .es256, zip: "DEF"),
							   key: PrivateSigningKey.generate(.es256))
		await #expect(throws: HealthCardError.self) {
			try await HealthCardVerifier(keyProvider: nil).verify(jws)
		}
		await #expect(throws: HealthCardError.self) {
			try await HealthCardVerifier(keyProvider: nil).verify(compactSerialization: "not.a.jws")
		}
	}

	@Test(arguments: [
		("https://issuer.example.org", true),
		("https://issuer.example.org/path", true),
		("https://issuer.example.org/", false),
		("http://issuer.example.org", false),
		("https://issuer.example.org?x=1", false),
		("issuer.example.org", false),
	])
	func issuerURLValidation(_ iss: String, _ valid: Bool) {
		#expect(HealthCardVerifier.isValidIssuerURL(iss) == valid)
	}

	// MARK: Revocation

	func revocableCard(rid: String, key: PrivateSigningKey, nbf: Double) throws -> JWS {
		var payload = try Fixtures.examplePayload()
		payload["nbf"] = nbf
		var vc = try #require(payload["vc"] as? [String: Any])
		vc["rid"] = rid
		payload["vc"] = vc
		return try Fixtures.signCard(payload, key: key, kid: try #require(JWK(key).kid))
	}

	func revocationVerifier(key: PrivateSigningKey) throws -> (HealthCardVerifier, MockHTTPClient) {
		var jwk = JWK(key.publicKey)
		jwk.crlVersion = 1
		var registry = TrustedIssuerRegistry()
		registry.add(IssuerInfo(issuer: TrustedIssuer(iss: Fixtures.exampleIssuer, name: "Test", isTrusted: true), keys: [jwk]))
		let http = MockHTTPClient()
		var verifier = HealthCardVerifier(registry: registry, keyProvider: nil,
										  revocationProvider: RemoteRevocationListProvider(httpClient: http))
		verifier.clockSkew = 0
		return (verifier, http)
	}

	@Test func revocationByRid() async throws {
		let key = try PrivateSigningKey.generate(.es256)
		let kid = try #require(JWK(key).kid)
		let crl = RevocationList(kid: kid, ctr: 1, rids: ["revoked1", "dated1.1700000000"])
		let (verifier, http) = try revocationVerifier(key: key)
		await http.setResponse(.json(crl), for: "\(Fixtures.exampleIssuer)/.well-known/crl/\(kid).json")

		let now = Date(timeIntervalSince1970: 1_800_000_000)
		var result = try await verifier.verify(try revocableCard(rid: "revoked1", key: key, nbf: 1_600_000_000), at: now)
		#expect(result.revocation == .revoked)
		#expect(!result.isValid)

		// Timestamped entry: revoked only if issued before the timestamp.
		result = try await verifier.verify(try revocableCard(rid: "dated1", key: key, nbf: 1_600_000_000), at: now)
		#expect(result.revocation == .revoked)
		result = try await verifier.verify(try revocableCard(rid: "dated1", key: key, nbf: 1_750_000_000), at: now)
		#expect(result.revocation == .notRevoked)

		result = try await verifier.verify(try revocableCard(rid: "other", key: key, nbf: 1_600_000_000), at: now)
		#expect(result.revocation == .notRevoked)
		#expect(result.isValid)

		// The CRL was fetched once and cached.
		#expect(await http.requestedURLs.count == 1)
	}

	@Test func revocationListUnavailable() async throws {
		let key = try PrivateSigningKey.generate(.es256)
		let (verifier, _) = try revocationVerifier(key: key)
		let result = try await verifier.verify(try revocableCard(rid: "abc", key: key, nbf: 1_600_000_000),
											   at: Date(timeIntervalSince1970: 1_800_000_000))
		guard case .unavailable = result.revocation else {
			Issue.record("Expected unavailable, got \(result.revocation)")
			return
		}
		#expect(result.isValid)  // an unreachable CRL is reported, not treated as revoked
	}

	@Test func revocationListSemantics() {
		let list = RevocationList(kid: "k", ctr: 2, rids: ["a", "b.1000", "c.notanumber"])
		#expect(list.isRevoked(rid: "a", issuedAt: nil))
		#expect(list.isRevoked(rid: "b", issuedAt: Date(timeIntervalSince1970: 999)))
		#expect(!list.isRevoked(rid: "b", issuedAt: Date(timeIntervalSince1970: 1000)))
		#expect(list.isRevoked(rid: "b", issuedAt: nil))
		#expect(list.isRevoked(rid: "c", issuedAt: Date(timeIntervalSince1970: 0)))
		#expect(!list.isRevoked(rid: "d", issuedAt: nil))
	}
}
