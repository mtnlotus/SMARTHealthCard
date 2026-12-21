/*
See the LICENSE.txt file for this sample’s licensing information.

Abstract:
JOSE signature algorithm identifiers.
*/

/**
 Signature algorithms understood by this package.

 - `ES256`: ECDSA P-256 / SHA-256. Required by SMART Health Cards 1.x.
 - `ES384`: ECDSA P-384 / SHA-384. Classical transitional algorithm in the SHC2 proposal.
 - `ML-DSA-65`: FIPS 204 post-quantum signature (RFC 9964), default in the SHC2 proposal.

 Unrecognized values decode as ``other(_:)`` so callers can report them rather than failing to parse.
 See https://datatracker.ietf.org/doc/html/rfc7518#section-3.1 and RFC 9964.
 */
public enum SignatureAlgorithm: Hashable, Sendable, Codable, RawRepresentable, CustomStringConvertible {
	case es256
	case es384
	case mlDSA65
	case other(String)

	public init(rawValue: String) {
		switch rawValue {
		case "ES256": self = .es256
		case "ES384": self = .es384
		case "ML-DSA-65": self = .mlDSA65
		default: self = .other(rawValue)
		}
	}

	public var rawValue: String {
		switch self {
		case .es256: return "ES256"
		case .es384: return "ES384"
		case .mlDSA65: return "ML-DSA-65"
		case .other(let value): return value
		}
	}

	public var description: String { rawValue }

	public init(from decoder: any Decoder) throws {
		self.init(rawValue: try decoder.singleValueContainer().decode(String.self))
	}

	public func encode(to encoder: any Encoder) throws {
		var container = encoder.singleValueContainer()
		try container.encode(rawValue)
	}
}
