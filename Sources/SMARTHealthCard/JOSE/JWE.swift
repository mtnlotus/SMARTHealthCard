//
//  JWE.swift
//  SMARTHealthCard
//
//  Compact JSON Web Encryption (RFC 7516) restricted to the profile used by SMART Health Links:
//  direct key agreement (`alg: "dir"`) with AES-256-GCM (`enc: "A256GCM"`).
//

import Foundation
import CryptoKit

/// The protected header of a JWE.
public struct JWEHeader: Codable, Hashable, Sendable {

	public var alg: String
	public var enc: String
	/// Content type of the plaintext, e.g. `application/smart-health-card`.
	public var cty: String?
	/// `"DEF"` if the plaintext was raw-DEFLATE compressed before encryption.
	public var zip: String?
	public var kid: String?

	public init(alg: String = "dir", enc: String = "A256GCM", cty: String? = nil, zip: String? = nil, kid: String? = nil) {
		self.alg = alg
		self.enc = enc
		self.cty = cty
		self.zip = zip
		self.kid = kid
	}
}

/**
 A compact-serialized JWE using `alg: "dir"` and `enc: "A256GCM"`.

 The five segments are `header . encryptedKey . iv . ciphertext . tag`. With direct encryption the encrypted-key
 segment must be empty. The additional authenticated data is the ASCII protected-header segment.
 */
public struct JWE: Hashable, Sendable {

	public let headerSegment: String
	public let header: JWEHeader
	public let iv: Data
	public let ciphertext: Data
	public let tag: Data

	public var compactSerialization: String {
		[headerSegment, "", Base64URL.encode(iv), Base64URL.encode(ciphertext), Base64URL.encode(tag)]
			.joined(separator: ".")
	}

	/// Parse a compact JWE. Only `dir` / `A256GCM` is accepted.
	public init(compactSerialization: some StringProtocol) throws(JOSEError) {
		let trimmed = compactSerialization.trimmingCharacters(in: .whitespacesAndNewlines)
		let segments = trimmed.split(separator: ".", omittingEmptySubsequences: false)
		guard segments.count == 5 else {
			throw .invalidSegmentCount(expected: 5, found: segments.count)
		}

		let header: JWEHeader
		do {
			header = try JSONDecoder().decode(JWEHeader.self, from: try Base64URL.decode(segments[0]))
		}
		catch {
			throw .invalidHeader("Unable to decode JWE protected header")
		}
		guard header.alg == "dir" else { throw .unsupportedAlgorithm(header.alg) }
		guard header.enc == "A256GCM" else { throw .unsupportedEncryption(header.enc) }
		if let zip = header.zip, zip != JWSHeader.deflate { throw .unsupportedCompression(zip) }
		guard segments[1].isEmpty else {
			throw .invalidHeader("Encrypted key must be empty for direct encryption")
		}

		let iv = try Base64URL.decode(segments[2])
		let tag = try Base64URL.decode(segments[4])
		guard iv.count == 12 else { throw .invalidHeader("A256GCM requires a 96-bit IV") }
		guard tag.count == 16 else { throw .invalidHeader("A256GCM requires a 128-bit tag") }

		self.headerSegment = String(segments[0])
		self.header = header
		self.iv = iv
		self.ciphertext = try Base64URL.decode(segments[3])
		self.tag = tag
	}

	/**
	 Decrypt with a 32-byte key, decompressing if `zip: "DEF"` is set.

	 - Parameter maxBytes: limit on the decompressed plaintext size.
	 */
	public func decrypt(key: Data, maxBytes: Int = DecompressionLimit.healthLink) throws(JOSEError) -> Data {
		guard key.count == 32 else { throw .invalidKey("A256GCM requires a 256-bit key") }
		let plaintext: Data
		do {
			let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
			plaintext = try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(headerSegment.utf8))
		}
		catch {
			throw .decryptionFailed
		}

		if header.zip == JWSHeader.deflate {
			return try plaintext.rawInflate(maxBytes: maxBytes)
		}
		guard plaintext.count <= maxBytes else { throw .sizeLimitExceeded(limit: maxBytes) }
		return plaintext
	}

	/**
	 Encrypt `plaintext` with a 32-byte key and a fresh random IV.

	 - Parameters:
	   - contentType: written to the `cty` header.
	   - compress: raw-DEFLATE the plaintext first and set `zip: "DEF"`.
	 */
	public static func encrypt(_ plaintext: Data, key: Data, contentType: String? = nil,
							   compress: Bool = false, kid: String? = nil) throws(JOSEError) -> JWE {
		guard key.count == 32 else { throw .invalidKey("A256GCM requires a 256-bit key") }
		let header = JWEHeader(cty: contentType, zip: compress ? JWSHeader.deflate : nil, kid: kid)
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
		guard let headerJSON = try? encoder.encode(header) else {
			throw .invalidHeader("Unable to encode JWE header")
		}
		let headerSegment = Base64URL.encode(headerJSON)
		let content = compress ? try plaintext.rawDeflate() : plaintext

		do {
			let box = try AES.GCM.seal(content, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(),
									   authenticating: Data(headerSegment.utf8))
			let compact = [headerSegment, "", Base64URL.encode(Data(box.nonce)),
						   Base64URL.encode(box.ciphertext), Base64URL.encode(box.tag)].joined(separator: ".")
			return try JWE(compactSerialization: compact)
		}
		catch let error as JOSEError {
			throw error
		}
		catch {
			throw .encryptionFailed
		}
	}
}

