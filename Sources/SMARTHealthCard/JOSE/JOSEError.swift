//
//  JOSEError.swift
//  SMARTHealthCard
//

import Foundation

/// Errors raised while parsing, verifying, encrypting, or decrypting JOSE objects (JWS, JWE, JWK).
public enum JOSEError: Error, Equatable, Sendable, LocalizedError {

	/// A value is not canonical, unpadded base64url (RFC 4648 §5).
	case invalidBase64URL

	/// A compact serialization had the wrong number of `.`-separated segments.
	case invalidSegmentCount(expected: Int, found: Int)

	/// A protected header could not be decoded or is missing a required member.
	case invalidHeader(String)

	/// The signature or key-management algorithm is not supported.
	case unsupportedAlgorithm(String)

	/// The JWE content-encryption algorithm is not supported.
	case unsupportedEncryption(String)

	/// The `zip` header value is not supported.
	case unsupportedCompression(String)

	/// A key is malformed or not usable for the requested operation.
	case invalidKey(String)

	/// DEFLATE data could not be compressed or decompressed.
	case compressionFailed

	/// Decompressed or decoded content exceeded the configured size limit.
	case sizeLimitExceeded(limit: Int)

	/// JWE authenticated decryption failed (wrong key or tampered content).
	case decryptionFailed

	/// JWE encryption failed in the underlying crypto library.
	case encryptionFailed

	/// Signing failed in the underlying crypto library.
	case signingFailed

	public var errorDescription: String? {
		switch self {
		case .invalidBase64URL:
			return "The data is not valid base64url."
		case .invalidSegmentCount(let expected, let found):
			return "The data format is invalid. Found \(found) instead of \(expected) segments."
		case .invalidHeader(let reason):
			return "Invalid JOSE header: \(reason)"
		case .unsupportedAlgorithm(let alg):
			return "Unsupported algorithm: \(alg)"
		case .unsupportedEncryption(let enc):
			return "Unsupported encryption: \(enc)"
		case .unsupportedCompression(let zip):
			return "Unsupported compression: \(zip)"
		case .invalidKey(let reason):
			return "Invalid key: \(reason)"
		case .compressionFailed:
			return "Unable to decompress data."
		case .sizeLimitExceeded(let limit):
			return "Content exceeds the maximum allowed size of \(limit) bytes."
		case .decryptionFailed:
			return "Unable to decrypt content."
		case .encryptionFailed:
			return "Unable to encrypt content."
		case .signingFailed:
			return "Unable to create signature."
		}
	}
}
