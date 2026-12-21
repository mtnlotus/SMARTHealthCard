//
//  SHCNumeric.swift
//  SMARTHealthCard
//
//  Numeric QR encoding of a SMART Health Card JWS (`shc:/...`).
//

import Foundation

/**
 The `shc:/` numeric QR encoding.

 Each JWS character `c` is written as the two-digit decimal `Ord(c) - 45`. Valid JWS characters
 (base64url plus `.`) therefore map to `00`…`77`.

 Chunked QR codes (`shc:/C/N/<digits>`) were deprecated in December 2022 but are still accepted by
 ``decode(chunks:)`` for backward compatibility.
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html#encoding-qrs
 */
public enum SHCNumeric {

	public static let prefix = "shc:/"

	static let offset: UInt8 = 45
	static let maxPairValue: UInt8 = UInt8(ascii: "z") - offset  // 77

	/// Encode a compact JWS as `shc:/<digits>`.
	public static func encode(_ jws: some StringProtocol) throws(HealthCardError) -> String {
		var digits = ""
		digits.reserveCapacity(prefix.count + jws.utf8.count * 2)
		digits += prefix
		for byte in jws.utf8 {
			guard byte >= offset, byte - offset <= maxPairValue else {
				throw .invalidNumericEncoding("Character outside the JWS alphabet")
			}
			let value = byte - offset
			digits.append(Character(Unicode.Scalar(UInt8(ascii: "0") + value / 10)))
			digits.append(Character(Unicode.Scalar(UInt8(ascii: "0") + value % 10)))
		}
		return digits
	}

	/**
	 Decode a single `shc:/<digits>` QR value to a compact JWS string.

	 Also accepts `shc:/1/1/<digits>`. Multi-chunk values must be combined with ``decode(chunks:)``.
	 Surrounding whitespace is ignored and the `shc:/` prefix is case-insensitive.
	 */
	public static func decode(_ qrValue: some StringProtocol) throws(HealthCardError) -> String {
		let chunk = try parseChunk(qrValue)
		guard chunk.total == 1 else {
			throw .invalidNumericEncoding("Chunk \(chunk.index) of \(chunk.total); all chunks are required")
		}
		return try decodeDigits(chunk.digits)
	}

	/// Combine and decode the chunks of a multi-QR health card. Chunks may be supplied in any order.
	public static func decode(chunks: [String]) throws(HealthCardError) -> String {
		guard !chunks.isEmpty else { throw .invalidNumericEncoding("No QR chunks") }
		var parsed: [Int: Substring] = [:]
		var total: Int?
		for value in chunks {
			let chunk = try parseChunk(value)
			if let total, total != chunk.total {
				throw .invalidNumericEncoding("Inconsistent chunk counts")
			}
			total = chunk.total
			guard parsed.updateValue(chunk.digits, forKey: chunk.index) == nil else {
				throw .invalidNumericEncoding("Duplicate chunk \(chunk.index)")
			}
		}
		guard let total, parsed.count == total else {
			throw .invalidNumericEncoding("Missing chunks: found \(parsed.count) of \(total ?? 0)")
		}
		let digits = (1...total).compactMap { parsed[$0] }.joined()
		return try decodeDigits(Substring(digits))
	}

	// MARK: Private

	private struct Chunk {
		let index: Int
		let total: Int
		let digits: Substring
	}

	private static func parseChunk(_ value: some StringProtocol) throws(HealthCardError) -> Chunk {
		let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
		guard trimmed.lowercased().hasPrefix(prefix) else {
			throw .invalidNumericEncoding("Missing '\(prefix)' prefix")
		}
		let body = trimmed.dropFirst(prefix.count)
		let parts = body.split(separator: "/", omittingEmptySubsequences: false)
		switch parts.count {
		case 1:
			return Chunk(index: 1, total: 1, digits: parts[0])
		case 3:
			guard let index = Int(parts[0]), let total = Int(parts[1]), total >= 1, (1...total).contains(index) else {
				throw .invalidNumericEncoding("Invalid chunk header")
			}
			return Chunk(index: index, total: total, digits: parts[2])
		default:
			throw .invalidNumericEncoding("Invalid QR structure")
		}
	}

	private static func decodeDigits(_ digits: Substring) throws(HealthCardError) -> String {
		let bytes = Array(digits.utf8)
		guard !bytes.isEmpty, bytes.count.isMultiple(of: 2) else {
			throw .invalidNumericEncoding("Digit count must be even and non-zero")
		}
		var output: [UInt8] = []
		output.reserveCapacity(bytes.count / 2)
		var i = 0
		while i < bytes.count {
			let hi = bytes[i], lo = bytes[i + 1]
			guard (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(hi),
				  (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(lo) else {
				throw .invalidNumericEncoding("Non-digit character")
			}
			let value = (hi - UInt8(ascii: "0")) * 10 + (lo - UInt8(ascii: "0"))
			guard value <= maxPairValue else {
				throw .invalidNumericEncoding("Digit pair \(value) is out of range")
			}
			output.append(value + offset)
			i += 2
		}
		return String(decoding: output, as: UTF8.self)
	}
}
