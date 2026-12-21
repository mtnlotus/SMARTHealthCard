/*
See the LICENSE.txt file for this sample’s licensing information.

Abstract:
Base64URL encoding and strict decoding (RFC 4648 §5), adapted from the WWDC21 sample.
*/

import Foundation

/**
 Unpadded base64url encoding and strict decoding.

 Decoding is *canonical*: it rejects padding (`=`), the standard-alphabet characters `+` and `/`,
 whitespace, impossible lengths (`count % 4 == 1`), and non-zero unused trailing bits. This prevents
 two different strings from decoding to the same bytes, which matters for signed content.
 */
public enum Base64URL {

	/// Encode bytes as unpadded base64url.
	public static func encode(_ data: some DataProtocol) -> String {
		Data(data).base64EncodedString()
			.replacingOccurrences(of: "+", with: "-")
			.replacingOccurrences(of: "/", with: "_")
			.replacingOccurrences(of: "=", with: "")
	}

	/// Decode an unpadded, canonical base64url string.
	public static func decode(_ value: some StringProtocol) throws(JOSEError) -> Data {
		let utf8 = value.utf8
		guard utf8.allSatisfy(isAlphabet) else {
			throw .invalidBase64URL
		}

		var base64 = value.replacingOccurrences(of: "-", with: "+")
			.replacingOccurrences(of: "_", with: "/")
		switch utf8.count % 4 {
		case 0: break
		case 2: base64 += "=="
		case 3: base64 += "="
		default: throw .invalidBase64URL
		}

		guard let data = Data(base64Encoded: base64) else {
			throw .invalidBase64URL
		}
		// Reject non-canonical encodings, e.g. non-zero unused trailing bits.
		guard encode(data).utf8.elementsEqual(utf8) else {
			throw .invalidBase64URL
		}
		return data
	}

	private static func isAlphabet(_ c: UInt8) -> Bool {
		switch c {
		case UInt8(ascii: "A")...UInt8(ascii: "Z"),
			 UInt8(ascii: "a")...UInt8(ascii: "z"),
			 UInt8(ascii: "0")...UInt8(ascii: "9"),
			 UInt8(ascii: "-"), UInt8(ascii: "_"):
			return true
		default:
			return false
		}
	}
}
