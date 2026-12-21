//
//  TestSupport.swift
//  SMARTHealthCardTests
//

import Foundation
@testable import SMARTHealthCard

enum TestError: Error {
	case failed(String)
}

/// Loads files from the `TestData` resource directory.
enum Fixtures {

	static func url(_ name: String, _ ext: String) throws -> URL {
		guard let url = Foundation.Bundle.module.url(forResource: "TestData/\(name)", withExtension: ext) else {
			throw TestError.failed("Missing fixture TestData/\(name).\(ext)")
		}
		return url
	}

	static func data(_ name: String, _ ext: String) throws -> Data {
		try Data(contentsOf: url(name, ext))
	}

	static func string(_ name: String, _ ext: String = "txt") throws -> String {
		try String(contentsOf: url(name, ext), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
	}

	static func json(_ name: String) throws -> Any {
		try JSONSerialization.jsonObject(with: data(name, "json"))
	}

	// MARK: Spec example card

	static let exampleIssuer = "https://spec.smarthealth.cards/examples/issuer"
	static let exampleKid = "3Kfdg-XwP-7gXyywtUfUADwBumDOPKMQx-iELL11W9s"

	static func exampleJWS() throws -> String { try string("example-00-d-jws") }

	/// The spec example QR value with its `shc:/` prefix (the fixture file contains only digits).
	static func exampleQR() throws -> String { "shc:/" + (try string("example-00-f-qr-code-numeric-value-0")) }

	/// The example issuer's signing key, including the private `d`.
	static func exampleSigningJWK() throws -> JWK {
		try JSONDecoder().decode(JWK.self, from: data("issuer.jwks.private.signing", "json"))
	}

	static func exampleSigningKey() throws -> PrivateSigningKey {
		try exampleSigningJWK().privateKey()
	}

	/// Public keys for the example issuer.
	static func examplePublicKeySet() throws -> JWKSet {
		JWKSet(keys: [try exampleSigningJWK().publicOnly])
	}

	static func directoryRegistry() throws -> TrustedIssuerRegistry {
		let snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: data("vci-directory", "json"))
		return TrustedIssuerRegistry(snapshot: snapshot)
	}

	/// The minified example payload as a mutable JSON dictionary.
	static func examplePayload() throws -> [String: Any] {
		guard let payload = try json("example-00-c-jws-payload-minified") as? [String: Any] else {
			throw TestError.failed("Bad payload fixture")
		}
		return payload
	}

	/// Sign a (possibly modified) payload with the example issuer key.
	static func signCard(_ payload: [String: Any], key: PrivateSigningKey? = nil, kid: String = exampleKid,
						 zip: String? = JWSHeader.deflate) throws -> JWS {
		let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
		return try JWS.sign(payload: data, header: JWSHeader(alg: .es256, kid: kid, zip: zip),
							key: key ?? exampleSigningKey())
	}

	// MARK: SMART Health Link fixtures

	static func ipsLinkURI() throws -> String { try string("shlink-ips") }
	static func ipsViewerURL() throws -> String { try string("shlink-ips-viewer") }
	static func ipsEncryptedBundle() throws -> String { try string("IPS_IG-bundle-01-enc") }
	static func ipsPayload() throws -> HealthLinkPayload {
		try JSONDecoder().decode(HealthLinkPayload.self, from: data("shl-payload-ips", "json"))
	}
}

/// A scripted, recording ``HTTPClient``.
actor MockHTTPClient: HTTPClient {

	struct Response: Sendable {
		var status: Int = 200
		var body: Data = Data()
		var headers: [String: String] = [:]
	}

	private var responses: [String: Response] = [:]
	private var failures: Set<String> = []
	private(set) var requests: [URLRequest] = []

	init(_ responses: [String: Response] = [:]) {
		self.responses = responses
	}

	func setResponse(_ response: Response, for url: String) {
		responses[url] = response
	}

	func setFailure(for url: String) {
		failures.insert(url)
	}

	var requestedURLs: [String] { requests.compactMap { $0.url?.absoluteString } }

	func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
		requests.append(request)
		let url = request.url?.absoluteString ?? ""
		if failures.contains(url) { throw URLError(.notConnectedToInternet) }
		let response = responses[url] ?? Response(status: 404)
		let http = HTTPURLResponse(url: request.url!, statusCode: response.status, httpVersion: "HTTP/1.1",
								   headerFields: response.headers)!
		return (response.body, http)
	}
}

extension MockHTTPClient.Response {
	static func json(_ object: some Encodable, status: Int = 200, headers: [String: String] = [:]) -> Self {
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
		return .init(status: status, body: (try? encoder.encode(object)) ?? Data(), headers: headers)
	}

	static func text(_ string: String, status: Int = 200, headers: [String: String] = [:]) -> Self {
		.init(status: status, body: Data(string.utf8), headers: headers)
	}
}
