//
//  JWKTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct JWKTests {

	@Test func specKeyThumbprintMatchesKid() throws {
		let set = try JSONDecoder().decode(JWKSet.self, from: Fixtures.data("issuer.jwks.private", "json"))
		let ecKeys = set.keys.filter { $0.kty == "EC" && $0.x != nil }
		#expect(ecKeys.count >= 2)
		for key in ecKeys {
			#expect(try key.thumbprint() == key.kid)
		}
	}

	/// The RFC 7638 example key is RSA (unsupported), so check the EC canonical form against an independently computed digest.
	@Test func ecThumbprintCanonicalForm() throws {
		let key = JWK(kty: "EC", kid: "ignored", use: "sig", alg: "ES256", crv: "P-256", x: "abc", y: "def")
		// Extra members (kid, use, alg) must not affect the thumbprint.
		let bare = JWK(kty: "EC", crv: "P-256", x: "abc", y: "def")
		#expect(try key.thumbprint() == bare.thumbprint())
		#expect(try key.thumbprint() == "iRochjM-0vrDsjZnFx0NFmEEUr9x-y_3picFFlvODmA")
	}

	@Test func akpThumbprintUsesAlgKtyPub() throws {
		let key = JWK(kty: "AKP", kid: "x", use: "sig", alg: "ML-DSA-65", pub: "AQID")
		let other = JWK(kty: "AKP", alg: "ML-DSA-65", pub: "AQID")
		#expect(try key.thumbprint() == other.thumbprint())
		let differentAlg = JWK(kty: "AKP", alg: "ML-DSA-87", pub: "AQID")
		#expect(try key.thumbprint() != differentAlg.thumbprint())
	}

	@Test(arguments: [SignatureAlgorithm.es256, .es384, .mlDSA65])
	func generatedKeyRoundTrip(_ algorithm: SignatureAlgorithm) throws {
		let privateKey = try PrivateSigningKey.generate(algorithm)
		let jwk = JWK(privateKey, includePrivate: true)
		#expect(jwk.kid == (try jwk.thumbprint()))
		#expect(jwk.signatureAlgorithm == algorithm)
		#expect(jwk.containsPrivateKey)
		#expect(!jwk.publicOnly.containsPrivateKey)

		// JSON round-trip, then sign with the decoded private key and verify with the decoded public key.
		let decoded = try JSONDecoder().decode(JWK.self, from: JSONEncoder().encode(jwk))
		let message = Data("hello".utf8)
		let signature = try decoded.privateKey().signature(for: message)
		#expect(try decoded.publicOnly.publicKey().isValidSignature(signature, for: message))
	}

	@Test func specKeyConvertsToP256() throws {
		let key = try Fixtures.exampleSigningJWK()
		guard case .p256 = try key.publicKey() else {
			Issue.record("Expected P-256 key")
			return
		}
		guard case .p256 = try key.privateKey() else {
			Issue.record("Expected P-256 private key")
			return
		}
	}

	@Test func canVerifyFiltersByUseOpsAndAlgorithm() throws {
		let key = JWK(try PrivateSigningKey.generate(.es256).publicKey)
		#expect(key.canVerify(.es256))
		#expect(!key.canVerify(.es384))
		#expect(!key.canVerify(.mlDSA65))

		var encryptionKey = key
		encryptionKey.use = "enc"
		#expect(!encryptionKey.canVerify(.es256))

		var signOnly = key
		signOnly.use = nil
		signOnly.keyOps = ["sign"]
		#expect(!signOnly.canVerify(.es256))
		signOnly.keyOps = ["verify"]
		#expect(signOnly.canVerify(.es256))

		var wrongAlg = key
		wrongAlg.alg = "ES384"
		#expect(wrongAlg.signatureAlgorithm == nil)
	}

	@Test func specEncryptionKeyIsNotASigningKey() throws {
		let set = try JSONDecoder().decode(JWKSet.self, from: Fixtures.data("issuer.jwks.private", "json"))
		let encKey = try #require(set.keys.first { $0.use == "enc" })
		#expect(!encKey.canVerify(.es256))
		#expect(encKey.signatureAlgorithm == nil)
		#expect(throws: JOSEError.self) { try encKey.publicKey() }
	}

	@Test func invalidKeysThrow() {
		#expect(throws: JOSEError.invalidKey("Missing 'x'")) {
			try JWK(kty: "EC", crv: "P-256", y: "AAAA").publicKey()
		}
		#expect(throws: JOSEError.invalidKey("EC coordinates must be 32 bytes")) {
			try JWK(kty: "EC", crv: "P-256", x: "AAAA", y: "AAAA").publicKey()
		}
		#expect(throws: JOSEError.self) {
			try JWK(kty: "RSA", alg: "RS256").publicKey()
		}
		#expect(throws: JOSEError.invalidKey("Missing 'd'")) {
			try Fixtures.exampleSigningJWK().publicOnly.privateKey()
		}
		#expect(throws: JOSEError.invalidKey("Missing 'pub'")) {
			try JWK(kty: "AKP", alg: "ML-DSA-65").publicKey()
		}
	}

	@Test func keySetSkipsUndecodableEntries() throws {
		let json = """
		{"keys": [
			{"kty": "AKP", "alg": "ML-DSA-65", "pub": "AQID", "kid": "pq"},
			{"kty": "RSA", "n": "abc", "e": "AQAB", "kid": "rsa"},
			"not a key",
			{"no-kty": true},
			{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "kid": "ec", "crlVersion": 3}
		]}
		"""
		let set = try JSONDecoder().decode(JWKSet.self, from: Data(json.utf8))
		#expect(set.keys.map(\.kid) == ["pq", "rsa", "ec"])
		#expect(set.keys(withID: "ec").first?.crlVersion == 3)
		#expect(set.keys(withID: "missing").isEmpty)
	}

	@Test func keyOpsCodingKey() throws {
		let key = try JSONDecoder().decode(JWK.self, from: Data(#"{"kty":"EC","key_ops":["verify"]}"#.utf8))
		#expect(key.keyOps == ["verify"])
		let encoded = String(decoding: try JSONEncoder().encode(key), as: UTF8.self)
		#expect(encoded.contains("key_ops"))
	}
}
