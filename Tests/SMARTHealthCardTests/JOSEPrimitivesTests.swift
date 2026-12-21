//
//  JOSEPrimitivesTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct Base64URLTests {

	@Test(arguments: [0, 1, 2, 3, 4, 5, 31, 32, 33, 256])
	func roundTrip(length: Int) throws {
		let data = Data((0..<length).map { UInt8(truncatingIfNeeded: $0 * 37 + 11) })
		let encoded = Base64URL.encode(data)
		#expect(!encoded.contains("="))
		#expect(!encoded.contains("+"))
		#expect(!encoded.contains("/"))
		#expect(try Base64URL.decode(encoded) == data)
	}

	@Test func decodesURLSafeAlphabet() throws {
		#expect(try Base64URL.decode("-_8") == Data([0xFB, 0xFF]))
	}

	@Test(arguments: ["AB==", "+/8", "ab cd", "A", "AAAAA", "AB", "AAB", "ä"])
	func rejectsNonCanonicalInput(_ input: String) {
		// "AB" and "AAB" have non-zero unused trailing bits; "A" and "AAAAA" are impossible lengths.
		#expect(throws: JOSEError.invalidBase64URL) {
			try Base64URL.decode(input)
		}
	}
}

@Suite struct CompressionTests {

	@Test func rawDeflateRoundTrip() throws {
		let text = Data(String(repeating: "SMART Health Card ", count: 500).utf8)
		let compressed = try text.rawDeflate()
		#expect(compressed.count < text.count / 10)
		#expect(try compressed.rawInflate(maxBytes: text.count) == text)
	}

	@Test func emptyRoundTrip() throws {
		#expect(try Data().rawDeflate().rawInflate(maxBytes: 10) == Data())
	}

	@Test func decompressesSpecExamplePayload() throws {
		// The spec example JWS payload is raw DEFLATE without a zlib header.
		let segments = try Fixtures.exampleJWS().split(separator: ".")
		let inflated = try Base64URL.decode(segments[1]).rawInflate(maxBytes: DecompressionLimit.healthCard)
		let expected = try Fixtures.data("example-00-c-jws-payload-minified", "json")
		let lhs = try JSONSerialization.jsonObject(with: inflated) as? NSDictionary
		let rhs = try JSONSerialization.jsonObject(with: expected) as? NSDictionary
		#expect(lhs == rhs)
	}

	@Test func enforcesSizeLimit() throws {
		// A decompression bomb: 4 MB of zeros compresses to a few KB.
		let bomb = try Data(count: 4 << 20).rawDeflate()
		#expect(bomb.count < 10_000)
		#expect(throws: JOSEError.sizeLimitExceeded(limit: 1 << 20)) {
			try bomb.rawInflate(maxBytes: 1 << 20)
		}
	}
}

@Suite struct SignatureAlgorithmTests {

	@Test func rawValues() throws {
		#expect(SignatureAlgorithm(rawValue: "ES256") == .es256)
		#expect(SignatureAlgorithm(rawValue: "ES384") == .es384)
		#expect(SignatureAlgorithm(rawValue: "ML-DSA-65") == .mlDSA65)
		#expect(SignatureAlgorithm(rawValue: "RS256") == .other("RS256"))
		#expect(SignatureAlgorithm.other("none").rawValue == "none")
	}

	@Test func codableRoundTrip() throws {
		let algorithms: [SignatureAlgorithm] = [.es256, .es384, .mlDSA65, .other("HS256")]
		let data = try JSONEncoder().encode(algorithms)
		#expect(String(decoding: data, as: UTF8.self) == #"["ES256","ES384","ML-DSA-65","HS256"]"#)
		#expect(try JSONDecoder().decode([SignatureAlgorithm].self, from: data) == algorithms)
	}

	@Test(arguments: [SignatureAlgorithm.es256, .es384, .mlDSA65])
	func signAndVerify(_ algorithm: SignatureAlgorithm) throws {
		let key = try PrivateSigningKey.generate(algorithm)
		#expect(key.algorithm == algorithm)
		let message = Data("message".utf8)
		let signature = try key.signature(for: message)
		#expect(key.publicKey.isValidSignature(signature, for: message))
		#expect(!key.publicKey.isValidSignature(signature, for: Data("other".utf8)))
		#expect(!key.publicKey.isValidSignature(Data([1, 2, 3]), for: message))
	}

	@Test func rawPublicKeySizes() throws {
		#expect(try PrivateSigningKey.generate(.es256).publicKey.rawPublicKey.count == 65)
		#expect(try PrivateSigningKey.generate(.es384).publicKey.rawPublicKey.count == 97)
		#expect(try PrivateSigningKey.generate(.mlDSA65).publicKey.rawPublicKey.count == 1952)
	}

	@Test func generateUnsupportedThrows() {
		#expect(throws: JOSEError.unsupportedAlgorithm("RS256")) {
			try PrivateSigningKey.generate(.other("RS256"))
		}
	}
}
