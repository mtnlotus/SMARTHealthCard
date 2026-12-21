//
//  IssuerDirectoryDecodingTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

/// Lenient decoding of issuer directories and `crlVersion`.
///
/// Published VCI directories contain non-conforming entries (for example a `crlVersion` encoded as `"1"`).
/// One bad entry must not discard the whole directory, and must never weaken revocation checking.
@Suite struct IssuerDirectoryDecodingTests {

	private func key(crlVersion: String?) -> String {
		let crl = crlVersion.map { #", "crlVersion": \#($0)"# } ?? ""
		return #"{"kty": "EC", "kid": "k1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "abc", "y": "def"\#(crl)}"#
	}

	private func issuer(_ iss: String, keys: [String]) -> String {
		#"{"issuer": {"iss": "\#(iss)", "name": "\#(iss)"}, "keys": [\#(keys.joined(separator: ","))]}"#
	}

	private func directory(_ issuers: [String]) -> Data {
		Data(#"{"directory": "test", "time": "2026-01-01T00:00:00Z", "issuerInfo": [\#(issuers.joined(separator: ","))]}"#.utf8)
	}

	private func decodeJWK(_ json: String) throws -> JWK {
		try JSONDecoder().decode(JWK.self, from: Data(json.utf8))
	}

	// MARK: crlVersion

	@Test func integerCRLVersionDecodes() throws {
		#expect(try decodeJWK(key(crlVersion: "69")).crlVersion == 69)
	}

	@Test func numericStringCRLVersionDecodes() throws {
		#expect(try decodeJWK(key(crlVersion: #""1""#)).crlVersion == 1)
	}

	@Test func missingOrNullCRLVersionIsNil() throws {
		#expect(try decodeJWK(key(crlVersion: nil)).crlVersion == nil)
		#expect(try decodeJWK(key(crlVersion: "null")).crlVersion == nil)
	}

	/// A key that claims a CRL but with an unreadable version is rejected, not treated as having no CRL.
	@Test(arguments: [#""one""#, #""""#, "1.5", "true"])
	func invalidCRLVersionRejectsKey(_ value: String) {
		#expect(throws: DecodingError.self) { try decodeJWK(key(crlVersion: value)) }
	}

	@Test func crlVersionEncodesAsInteger() throws {
		let decoded = try decodeJWK(key(crlVersion: #""1""#))
		let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded)) as? [String: Any]
		#expect(encoded?["crlVersion"] as? Int == 1)
		#expect(encoded?["crlVersion"] is String == false)
	}

	@Test func otherJWKMembersStillDecode() throws {
		let jwk = try decodeJWK(#"{"kty": "EC", "kid": "k", "key_ops": ["verify"], "crv": "P-384", "x": "a", "y": "b", "x5c": ["c"]}"#)
		#expect(jwk.keyOps == ["verify"])
		#expect(jwk.crv == "P-384")
		#expect(jwk.x5c == ["c"])
	}

	@Test func missingKtyIsRejected() {
		#expect(throws: DecodingError.self) { try decodeJWK(#"{"kid": "k"}"#) }
	}

	// MARK: Issuer keys

	@Test func malformedKeyIsDroppedButIssuerKept() throws {
		let data = directory([issuer("https://a.example", keys: [key(crlVersion: "2"), key(crlVersion: #""bad""#)])])
		let snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: data)
		#expect(snapshot.issuerInfo.count == 1)
		#expect(snapshot.issuerInfo.first?.keys?.count == 1)
		#expect(snapshot.issuerInfo.first?.keys?.first?.crlVersion == 2)
		#expect(snapshot.skippedIssuerCount == 0)
	}

	// MARK: Directory

	@Test func stringCRLVersionNoLongerFailsDirectory() throws {
		let data = directory([
			issuer("https://a.example", keys: [key(crlVersion: "4")]),
			issuer("https://b.example", keys: [key(crlVersion: #""1""#)]),
		])
		let snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: data)
		#expect(snapshot.issuerInfo.map(\.issuer.iss) == ["https://a.example", "https://b.example"])
		#expect(snapshot.skippedIssuerCount == 0)
	}

	@Test func malformedIssuerIsSkippedAndOthersLoad() throws {
		let data = directory([
			issuer("https://a.example", keys: [key(crlVersion: nil)]),
			#"{"issuer": {"iss": "https://broken.example"}}"#,   // missing required name
			issuer("https://c.example", keys: [key(crlVersion: nil)]),
		])
		let snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: data)
		#expect(snapshot.issuerInfo.map(\.issuer.iss) == ["https://a.example", "https://c.example"])
		#expect(snapshot.skippedIssuerCount == 1)
	}

	/// Skipping fails closed: a skipped issuer is not in the registry, so it is never trusted.
	@Test @MainActor func skippedIssuerIsNotTrusted() throws {
		let data = directory([
			issuer("https://a.example", keys: [key(crlVersion: nil)]),
			#"{"issuer": {"iss": "https://broken.example"}}"#,
		])
		let manager = TrustManager()
		try manager.addIssuerDirectory(data: data, name: "test")
		#expect(manager.issuer(iss: "https://a.example")?.issuer.isTrusted == true)
		#expect(manager.issuer(iss: "https://broken.example") == nil)
	}

	@Test func directoryWithoutIssuerListIsRejected() {
		#expect(throws: DecodingError.self) {
			try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: Data(#"{"directory": "x"}"#.utf8))
		}
	}

	@Test @MainActor func invalidDirectoryStillReportsError() {
		let manager = TrustManager()
		#expect(throws: TrustError.invalidDirectory("bad")) {
			try manager.addIssuerDirectory(data: Data("not json".utf8), name: "bad")
		}
	}
}
