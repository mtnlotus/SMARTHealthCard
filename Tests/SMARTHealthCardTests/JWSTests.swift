//
//  JWSTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct JWSTests {

	@Test func parsesSpecExample() throws {
		let compact = try Fixtures.exampleJWS()
		let jws = try JWS(compactSerialization: compact)
		#expect(jws.header.alg == .es256)
		#expect(jws.header.zip == "DEF")
		#expect(jws.header.kid == Fixtures.exampleKid)
		#expect(jws.signature.count == 64)
		#expect(jws.compactSerialization == compact)

		let payload = try JSONDecoder().decode(HealthCardPayload.self, from: jws.payload)
		#expect(payload.iss == Fixtures.exampleIssuer)
	}

	@Test func verifiesSpecExampleSignatureOffline() throws {
		let jws = try JWS(compactSerialization: Fixtures.exampleJWS())
		let key = try Fixtures.exampleSigningJWK().publicOnly.publicKey()
		#expect(jws.isValidSignature(using: key))
	}

	@Test func rejectsWrongKeyAndWrongAlgorithm() throws {
		let jws = try JWS(compactSerialization: Fixtures.exampleJWS())
		#expect(!jws.isValidSignature(using: try PrivateSigningKey.generate(.es256).publicKey))
		// A key for a different algorithm must never be used, even if the bytes happened to verify.
		#expect(!jws.isValidSignature(using: try PrivateSigningKey.generate(.es384).publicKey))
	}

	@Test func detectsTamperedPayload() throws {
		let original = try JWS(compactSerialization: Fixtures.exampleJWS())
		var payload = try Fixtures.examplePayload()
		payload["iss"] = "https://attacker.example"
		let forged = try Fixtures.signCard(payload, key: PrivateSigningKey.generate(.es256))
		let spliced = "\(original.headerSegment).\(forged.payloadSegment).\(original.signatureSegment)"
		let jws = try JWS(compactSerialization: spliced)
		#expect(!jws.isValidSignature(using: try Fixtures.exampleSigningJWK().publicKey()))
	}

	@Test func detectsTamperedSignature() throws {
		let original = try JWS(compactSerialization: Fixtures.exampleJWS())
		var signature = original.signature
		signature[0] ^= 0x01
		let tampered = "\(original.headerSegment).\(original.payloadSegment).\(Base64URL.encode(signature))"
		let key = try Fixtures.exampleSigningJWK().publicKey()
		#expect(!(try JWS(compactSerialization: tampered)).isValidSignature(using: key))
	}

	@Test(arguments: [SignatureAlgorithm.es256, .es384, .mlDSA65])
	func signAndVerifyRoundTrip(_ algorithm: SignatureAlgorithm) throws {
		let key = try PrivateSigningKey.generate(algorithm)
		let payload = Data(#"{"hello":"world"}"#.utf8)
		for zip in [nil, JWSHeader.deflate] {
			let jws = try JWS.sign(payload: payload, header: JWSHeader(alg: .es256, kid: "k", zip: zip), key: key)
			#expect(jws.header.alg == algorithm)   // alg comes from the key
			#expect(jws.payload == payload)
			#expect(jws.isValidSignature(using: key.publicKey))
			let reparsed = try JWS(compactSerialization: jws.compactSerialization)
			#expect(reparsed == jws)
		}
	}

	@Test(arguments: ["a.b", "a.b.c.d", "", "....."])
	func rejectsWrongSegmentCount(_ input: String) {
		#expect(throws: JOSEError.self) {
			try JWS(compactSerialization: input)
		}
	}

	@Test func rejectsEmptySignatureAndBadHeader() throws {
		let original = try JWS(compactSerialization: Fixtures.exampleJWS())
		#expect(throws: JOSEError.self) {
			try JWS(compactSerialization: "\(original.headerSegment).\(original.payloadSegment).")
		}
		let badHeader = Base64URL.encode(Data(#"{"kid":"x"}"#.utf8))
		#expect(throws: JOSEError.invalidHeader("Unable to decode protected header")) {
			try JWS(compactSerialization: "\(badHeader).\(original.payloadSegment).\(original.signatureSegment)")
		}
	}

	@Test func rejectsUnsupportedCompression() throws {
		let header = Base64URL.encode(Data(#"{"alg":"ES256","zip":"GZIP"}"#.utf8))
		#expect(throws: JOSEError.unsupportedCompression("GZIP")) {
			try JWS(compactSerialization: "\(header).AAAA.AAAA")
		}
		#expect(throws: JOSEError.unsupportedCompression("GZIP")) {
			try JWS.sign(payload: Data(), header: JWSHeader(alg: .es256, zip: "GZIP"), key: PrivateSigningKey.generate(.es256))
		}
	}

	@Test func unknownAlgorithmParsesButNeverVerifies() throws {
		let header = Base64URL.encode(Data(#"{"alg":"none"}"#.utf8))
		let jws = try JWS(compactSerialization: "\(header).e30.AAAA")
		#expect(jws.header.alg == .other("none"))
		#expect(!jws.isValidSignature(using: try PrivateSigningKey.generate(.es256).publicKey))
	}

	@Test func enforcesPayloadSizeLimit() throws {
		let payload = Data(count: 2 << 20)
		let jws = try JWS.sign(payload: payload, header: JWSHeader(alg: .es256, zip: JWSHeader.deflate),
							   key: PrivateSigningKey.generate(.es256))
		#expect(throws: JOSEError.sizeLimitExceeded(limit: DecompressionLimit.healthCard)) {
			try JWS(compactSerialization: jws.compactSerialization)
		}
	}
}

@Suite struct JWETests {

	/// The real SHL demo vector: decrypt with the key from the link payload.
	@Test func decryptsIPSBundleFixture() throws {
		let jwe = try JWE(compactSerialization: Fixtures.ipsEncryptedBundle())
		#expect(jwe.header.alg == "dir")
		#expect(jwe.header.enc == "A256GCM")
		let plaintext = try jwe.decrypt(key: Fixtures.ipsPayload().keyData())

		let decrypted = try JSONSerialization.jsonObject(with: plaintext) as? NSDictionary
		let expected = try Fixtures.json("IPS_IG-bundle-01") as? NSDictionary
		#expect(decrypted != nil)
		#expect(decrypted == expected)
	}

	@Test(arguments: [false, true])
	func encryptDecryptRoundTrip(compress: Bool) throws {
		let key = Data((0..<32).map { UInt8($0) })
		let plaintext = Data(String(repeating: "IPS ", count: 200).utf8)
		let jwe = try JWE.encrypt(plaintext, key: key, contentType: "application/fhir+json", compress: compress, kid: "k1")
		#expect(jwe.header.cty == "application/fhir+json")
		#expect(jwe.header.zip == (compress ? "DEF" : nil))
		#expect(jwe.header.kid == "k1")
		#expect(jwe.compactSerialization.split(separator: ".", omittingEmptySubsequences: false)[1].isEmpty)

		let reparsed = try JWE(compactSerialization: jwe.compactSerialization)
		#expect(try reparsed.decrypt(key: key) == plaintext)
	}

	@Test func freshIVForEachEncryption() throws {
		let key = Data(repeating: 7, count: 32)
		let a = try JWE.encrypt(Data("x".utf8), key: key)
		let b = try JWE.encrypt(Data("x".utf8), key: key)
		#expect(a.iv != b.iv)
	}

	@Test func wrongKeyFails() throws {
		let jwe = try JWE(compactSerialization: Fixtures.ipsEncryptedBundle())
		#expect(throws: JOSEError.decryptionFailed) {
			try jwe.decrypt(key: Data(repeating: 0, count: 32))
		}
		#expect(throws: JOSEError.invalidKey("A256GCM requires a 256-bit key")) {
			try jwe.decrypt(key: Data(repeating: 0, count: 16))
		}
	}

	@Test func tamperedCiphertextTagOrHeaderFails() throws {
		let key = Data(repeating: 1, count: 32)
		let jwe = try JWE.encrypt(Data("secret".utf8), key: key, contentType: "text/plain")
		var parts = jwe.compactSerialization.split(separator: ".", omittingEmptySubsequences: false).map(String.init)

		var ciphertext = jwe.ciphertext
		ciphertext[0] ^= 1
		var tampered = parts
		tampered[3] = Base64URL.encode(ciphertext)
		#expect(throws: JOSEError.decryptionFailed) {
			try JWE(compactSerialization: tampered.joined(separator: ".")).decrypt(key: key)
		}

		var tag = jwe.tag
		tag[15] ^= 1
		tampered = parts
		tampered[4] = Base64URL.encode(tag)
		#expect(throws: JOSEError.decryptionFailed) {
			try JWE(compactSerialization: tampered.joined(separator: ".")).decrypt(key: key)
		}

		// The protected header is authenticated data.
		parts[0] = Base64URL.encode(Data(#"{"alg":"dir","cty":"text/html","enc":"A256GCM"}"#.utf8))
		#expect(throws: JOSEError.decryptionFailed) {
			try JWE(compactSerialization: parts.joined(separator: ".")).decrypt(key: key)
		}
	}

	@Test func rejectsUnsupportedProfiles() throws {
		func compact(_ header: String, encryptedKey: String = "") -> String {
			[Base64URL.encode(Data(header.utf8)), encryptedKey, Base64URL.encode(Data(count: 12)), "AAAA",
			 Base64URL.encode(Data(count: 16))].joined(separator: ".")
		}
		#expect(throws: JOSEError.unsupportedAlgorithm("RSA-OAEP")) {
			try JWE(compactSerialization: compact(#"{"alg":"RSA-OAEP","enc":"A256GCM"}"#))
		}
		#expect(throws: JOSEError.unsupportedEncryption("A128CBC-HS256")) {
			try JWE(compactSerialization: compact(#"{"alg":"dir","enc":"A128CBC-HS256"}"#))
		}
		#expect(throws: JOSEError.unsupportedCompression("GZIP")) {
			try JWE(compactSerialization: compact(#"{"alg":"dir","enc":"A256GCM","zip":"GZIP"}"#))
		}
		#expect(throws: JOSEError.self) {
			try JWE(compactSerialization: compact(#"{"alg":"dir","enc":"A256GCM"}"#, encryptedKey: "AAAA"))
		}
		#expect(throws: JOSEError.invalidSegmentCount(expected: 5, found: 3)) {
			try JWE(compactSerialization: "a.b.c")
		}
	}

	@Test func enforcesDecompressedSizeLimit() throws {
		let key = Data(repeating: 2, count: 32)
		let jwe = try JWE.encrypt(Data(count: 1 << 20), key: key, compress: true)
		#expect(throws: JOSEError.sizeLimitExceeded(limit: 1000)) {
			try jwe.decrypt(key: key, maxBytes: 1000)
		}
		let uncompressed = try JWE.encrypt(Data(count: 2000), key: key)
		#expect(throws: JOSEError.sizeLimitExceeded(limit: 1000)) {
			try uncompressed.decrypt(key: key, maxBytes: 1000)
		}
	}
}
