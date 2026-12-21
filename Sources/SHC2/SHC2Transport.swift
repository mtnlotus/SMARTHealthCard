//
//  SHC2Transport.swift
//  SHC2
//
//  Text transports for SHC2 card bytes (spec/transport.md):
//  - QR text:   `shc2:/<digits>`, optionally after a viewer URL and `#`
//  - Link text: `shc2:/b/<base64url>`, optionally after a viewer URL and `#`
//

import Foundation
import SMARTHealthCard

public enum SHC2Transport {

	public static let prefix = "shc2:/"
	public static let linkPrefix = "shc2:/b/"

	/// Digits produced for a tail block of `k` bytes (index = k). A full 7-byte block uses 17 digits.
	static let digitsForBytes = [0, 3, 5, 8, 10, 13, 15, 17]

	// MARK: Decoding

	/**
	 Extract card bytes from QR or link text.

	 Everything before the first `shc2:/` is ignored (e.g. a viewer URL), and trailing ASCII whitespace is trimmed.
	 */
	public static func cardBytes(from text: some StringProtocol) throws(SHC2Error) -> Data {
		guard let range = text.range(of: prefix) else {
			throw .invalidTransport("Missing '\(prefix)'")
		}
		let remainder = text[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
		if remainder.hasPrefix("b/") {
			return try decodeBase64URL(remainder.dropFirst(2))
		}
		return try decodeDigits(Substring(remainder))
	}

	/// Decode QR digits: 17-digit groups for each 7 bytes, plus a shorter tail group.
	public static func decodeDigits(_ digits: Substring) throws(SHC2Error) -> Data {
		let ascii = Array(digits.utf8)
		guard ascii.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else {
			throw .invalidTransport("not a digit string")
		}
		let fullBlocks = ascii.count / 17
		let tailDigits = ascii.count % 17
		guard let tailBytes = digitsForBytes.firstIndex(of: tailDigits), tailBytes < 7 else {
			throw .invalidTransport("impossible length")
		}

		var output = Data(capacity: fullBlocks * 7 + tailBytes)
		var index = 0
		func appendBlock(digitCount: Int, byteCount: Int) throws(SHC2Error) {
			var value: UInt64 = 0
			for digit in ascii[index..<(index + digitCount)] {
				value = value * 10 + UInt64(digit - UInt8(ascii: "0"))
			}
			// 17 digits can exceed 2^56; check before shifting out.
			guard byteCount == 8 || value < (UInt64(1) << (8 * byteCount)) else {
				throw .invalidTransport("out of range")
			}
			for shift in stride(from: byteCount - 1, through: 0, by: -1) {
				output.append(UInt8(truncatingIfNeeded: value >> (8 * shift)))
			}
			index += digitCount
		}
		for _ in 0..<fullBlocks {
			try appendBlock(digitCount: 17, byteCount: 7)
		}
		if tailBytes > 0 {
			try appendBlock(digitCount: tailDigits, byteCount: tailBytes)
		}
		return output
	}

	static func decodeBase64URL(_ text: Substring) throws(SHC2Error) -> Data {
		guard text.utf8.count % 4 != 1 else {
			throw .invalidTransport("impossible length")
		}
		do {
			return try Base64URL.decode(text)
		}
		catch {
			throw .invalidTransport("not canonical base64url")
		}
	}

	// MARK: Encoding

	/// Encode card bytes as `shc2:/<digits>` for a QR code.
	public static func qrText(for bytes: Data, viewerPrefix: String? = nil) -> String {
		var digits = ""
		var index = bytes.startIndex
		while index < bytes.endIndex {
			let end = bytes.index(index, offsetBy: 7, limitedBy: bytes.endIndex) ?? bytes.endIndex
			let block = bytes[index..<end]
			let value = block.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
			let width = digitsForBytes[block.count]
			let text = String(value)
			digits += String(repeating: "0", count: width - text.count) + text
			index = end
		}
		return (viewerPrefix.map { $0 + "#" } ?? "") + prefix + digits
	}

	/// Encode card bytes as `shc2:/b/<base64url>` link text (not for QR codes).
	public static func linkText(for bytes: Data, viewerPrefix: String? = nil) -> String {
		(viewerPrefix.map { $0 + "#" } ?? "") + linkPrefix + Base64URL.encode(bytes)
	}
}
