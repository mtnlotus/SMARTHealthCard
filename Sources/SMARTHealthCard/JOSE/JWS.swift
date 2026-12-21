/*
See the LICENSE.txt file for this sample’s licensing information.

Abstract:
A struct that represents a JSON Web Signature (JWS) in compact serialization.
*/

import Foundation

/**
 The protected header of a JWS.

 `zip` is not part of RFC 7515; SMART Health Cards use `"zip": "DEF"` to indicate the payload is raw-DEFLATE
 compressed before signing.
 */
public struct JWSHeader: Codable, Hashable, Sendable {

	public var alg: SignatureAlgorithm
	public var kid: String?
	public var typ: String?
	public var cty: String?
	public var zip: String?

	public init(alg: SignatureAlgorithm, kid: String? = nil, typ: String? = nil, cty: String? = nil, zip: String? = nil) {
		self.alg = alg
		self.kid = kid
		self.typ = typ
		self.cty = cty
		self.zip = zip
	}

	/// The value of `zip` for raw DEFLATE compression.
	public static let deflate = "DEF"
}

/**
 A JSON Web Signature in compact serialization (RFC 7515 §7.1).

 Parsing validates the structure and decodes the header and payload, but does **not** verify the signature;
 call ``isValidSignature(using:)`` with a key obtained from a trusted source.
 */
public struct JWS: Hashable, Sendable {

	/// The base64url-encoded protected header segment, exactly as received.
	public let headerSegment: String

	/// The base64url-encoded payload segment, exactly as received.
	public let payloadSegment: String

	/// The base64url-encoded signature segment, exactly as received.
	public let signatureSegment: String

	/// The decoded protected header.
	public let header: JWSHeader

	/// The decoded payload, decompressed if the header specifies `zip: "DEF"`.
	public let payload: Data

	/// The decoded signature bytes.
	public let signature: Data

	/// The compact serialization: `header.payload.signature`.
	public var compactSerialization: String {
		"\(headerSegment).\(payloadSegment).\(signatureSegment)"
	}

	/// The bytes covered by the signature: ASCII(`header.payload`).
	public var signingInput: Data {
		Data("\(headerSegment).\(payloadSegment)".utf8)
	}

	/**
	 Parse a compact serialization.

	 - Parameter maxPayloadBytes: limit on the decompressed payload size.
	 */
	public init(compactSerialization: some StringProtocol,
				maxPayloadBytes: Int = DecompressionLimit.healthCard) throws(JOSEError) {
		let segments = compactSerialization.split(separator: ".", omittingEmptySubsequences: false)
		guard segments.count == 3 else {
			throw .invalidSegmentCount(expected: 3, found: segments.count)
		}

		let headerData = try Base64URL.decode(segments[0])
		let header: JWSHeader
		do {
			header = try JSONDecoder().decode(JWSHeader.self, from: headerData)
		}
		catch {
			throw .invalidHeader("Unable to decode protected header")
		}

		var payload = try Base64URL.decode(segments[1])
		switch header.zip {
		case nil:
			guard payload.count <= maxPayloadBytes else { throw .sizeLimitExceeded(limit: maxPayloadBytes) }
		case JWSHeader.deflate?:
			payload = try payload.rawInflate(maxBytes: maxPayloadBytes)
		case let other?:
			throw .unsupportedCompression(other)
		}

		let signature = try Base64URL.decode(segments[2])
		guard !signature.isEmpty else {
			throw .invalidSegmentCount(expected: 3, found: 2)
		}

		self.headerSegment = String(segments[0])
		self.payloadSegment = String(segments[1])
		self.signatureSegment = String(segments[2])
		self.header = header
		self.payload = payload
		self.signature = signature
	}

	/**
	 Verify the signature with `key`.

	 Returns `false` if the header `alg` does not match the key's algorithm, so a key can never be used
	 with an algorithm it wasn't issued for.
	 */
	public func isValidSignature(using key: PublicSigningKey) -> Bool {
		guard header.alg == key.algorithm else { return false }
		return key.isValidSignature(signature, for: signingInput)
	}

	/**
	 Create a signed JWS.

	 The header's `alg` is set from `key`. If `header.zip` is `"DEF"`, the payload is raw-DEFLATE compressed before
	 signing.
	 */
	public static func sign(payload: Data, header: JWSHeader, key: PrivateSigningKey) throws(JOSEError) -> JWS {
		var header = header
		header.alg = key.algorithm

		let encoder = JSONEncoder()
		encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
		guard let headerJSON = try? encoder.encode(header) else {
			throw .invalidHeader("Unable to encode protected header")
		}

		let encodedPayload: Data
		switch header.zip {
		case nil: encodedPayload = payload
		case JWSHeader.deflate?: encodedPayload = try payload.rawDeflate()
		case let other?: throw .unsupportedCompression(other)
		}

		let headerSegment = Base64URL.encode(headerJSON)
		let payloadSegment = Base64URL.encode(encodedPayload)
		let signature = try key.signature(for: Data("\(headerSegment).\(payloadSegment)".utf8))
		return try JWS(compactSerialization: "\(headerSegment).\(payloadSegment).\(Base64URL.encode(signature))",
					   maxPayloadBytes: Swift.max(payload.count, 1))
	}
}
