//
//  SHC2TestSupport.swift
//  SHC2Tests
//

import Foundation
@testable import SHC2
import SMARTHealthCard

enum Vectors {

	/// Vectors from `jmandel/shc2-poc` at commit 8ade575 (see Vectors/SOURCE.md).
	static func load(_ file: String) throws -> [[String: Any]] {
		guard let url = Foundation.Bundle.module.url(forResource: "Vectors/\(file)", withExtension: "json"),
			  let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any],
			  let vectors = root["vectors"] as? [[String: Any]] else {
			throw VectorError.missing(file)
		}
		return vectors
	}

	static func named(_ name: String, in file: String) throws -> [String: Any] {
		guard let vector = try load(file).first(where: { $0["name"] as? String == name }) else {
			throw VectorError.missing(name)
		}
		return vector
	}

	static func jwks(_ vector: [String: Any]) throws -> JWKSet {
		let data = try JSONSerialization.data(withJSONObject: vector["jwks"] as Any)
		return try JSONDecoder().decode(JWKSet.self, from: data)
	}

	enum VectorError: Error {
		case missing(String)
	}
}

extension Data {
	init(hex: String) {
		var bytes: [UInt8] = []
		var index = hex.startIndex
		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			bytes.append(UInt8(hex[index..<next], radix: 16)!)
			index = next
		}
		self.init(bytes)
	}

	var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// A scripted, recording HTTP client.
actor MockHTTP: HTTPClient {
	private var responses: [String: (Int, Data)]
	private(set) var requestedURLs: [String] = []

	init(_ responses: [String: (Int, Data)] = [:]) {
		self.responses = responses
	}

	func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
		let url = request.url!.absoluteString
		requestedURLs.append(url)
		guard let (status, body) = responses[url] else { throw URLError(.cannotFindHost) }
		return (body, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
	}
}

/// Test helpers for building cards.
enum CardFactory {

	static let issuer = "issuer.example.org"

	/// A `raw` codec body carrying a JSON envelope.
	static func rawBody(_ json: String = #"{"shlink":{"url":"https://shl.example.org/m","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#) throws -> SHC2CardBody {
		try SHC2CardBody(bytes: Data([0x01]) + Data(json.utf8))
	}

	static func unsigned(_ body: SHC2CardBody) throws -> SHC2Card {
		try SHC2Card(bytes: SHC2Card.encode(body: body, authentication: .unsigned))
	}

	/// Sign `body` with a fresh key, returning the card and a JWKS containing the public key.
	static func signed(_ body: SHC2CardBody, algorithm: SignatureAlgorithm, binding: SHC2Binding = .none,
					   useKeyHint: Bool = false) throws -> (SHC2Card, JWKSet, PrivateSigningKey) {
		let key = try PrivateSigningKey.generate(algorithm)
		let jwk = JWK(key.publicKey)
		let reference: SHC2KeyReference = useKeyHint
			? .keyHint(SHC2Verifier.keyHint(key.publicKey))
			: .issuerKeyID(issuer: issuer, kidPrefix: SHC2Verifier.kidPrefix(jwk.kid!))
		let bytes = try SHC2Verifier.sign(body: body, key: key, keyReference: reference, binding: binding)
		return (try SHC2Card(bytes: bytes), JWKSet(keys: [jwk]), key)
	}

	static func verifier(keys: JWKSet, issuer: String = issuer) -> SHC2Verifier {
		SHC2Verifier(keyProvider: nil, pinnedKeys: keys, pinnedKeysIssuer: issuer, trustedIssuers: [issuer])
	}
}
