/*
See the LICENSE.txt file for this sample’s licensing information.

Abstract:
A structure that represents a JSON Web Key (JWK), extended for EC P-256/P-384 and AKP (ML-DSA) keys.
*/

import Foundation
import CryptoKit

/**
 A JSON Web Key (RFC 7517).

 Supports elliptic-curve keys (`kty: "EC"`, P-256 and P-384) and Algorithm Key Pair keys
 (`kty: "AKP"`, RFC 9964) for ML-DSA-65. Keys of other types decode successfully so that a single
 unfamiliar key never breaks a whole ``JWKSet``; they simply can't be converted to a ``PublicSigningKey``.
 */
public struct JWK: Codable, Hashable, Sendable {

	public var kty: String
	public var kid: String?
	public var use: String?
	public var alg: String?
	public var keyOps: [String]?

	// Elliptic-curve members.
	public var crv: String?
	public var x: String?
	public var y: String?
	/// EC private key. Must never be present in a published key set.
	public var d: String?

	// AKP (RFC 9964) members.
	public var pub: String?
	/// AKP private seed. Must never be present in a published key set.
	public var priv: String?

	/// X.509 certificate chain, passed through for PKI trust frameworks.
	public var x5c: [String]?

	/// SMART Health Cards revocation: present when the issuer publishes a CRL for this key.
	public var crlVersion: Int?

	enum CodingKeys: String, CodingKey {
		case kty, kid, use, alg, crv, x, y, d, pub, priv, x5c, crlVersion
		case keyOps = "key_ops"
	}

	public init(kty: String, kid: String? = nil, use: String? = nil, alg: String? = nil, keyOps: [String]? = nil,
				crv: String? = nil, x: String? = nil, y: String? = nil, d: String? = nil,
				pub: String? = nil, priv: String? = nil, x5c: [String]? = nil, crlVersion: Int? = nil) {
		self.kty = kty
		self.kid = kid
		self.use = use
		self.alg = alg
		self.keyOps = keyOps
		self.crv = crv
		self.x = x
		self.y = y
		self.d = d
		self.pub = pub
		self.priv = priv
		self.x5c = x5c
		self.crlVersion = crlVersion
	}

	/**
	 Decodes a JWK, accepting `crlVersion` as an integer or a numeric string.

	 The SMART Health Cards spec defines `crlVersion` as an integer, but some published issuer directories
	 encode it as a string (for example `"1"`). A numeric string decodes to its integer value. Any other
	 value fails decoding, so the key is rejected rather than silently losing its revocation list.
	 Encoding always writes an integer.
	 */
	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		self.kty = try container.decode(String.self, forKey: .kty)
		self.kid = try container.decodeIfPresent(String.self, forKey: .kid)
		self.use = try container.decodeIfPresent(String.self, forKey: .use)
		self.alg = try container.decodeIfPresent(String.self, forKey: .alg)
		self.keyOps = try container.decodeIfPresent([String].self, forKey: .keyOps)
		self.crv = try container.decodeIfPresent(String.self, forKey: .crv)
		self.x = try container.decodeIfPresent(String.self, forKey: .x)
		self.y = try container.decodeIfPresent(String.self, forKey: .y)
		self.d = try container.decodeIfPresent(String.self, forKey: .d)
		self.pub = try container.decodeIfPresent(String.self, forKey: .pub)
		self.priv = try container.decodeIfPresent(String.self, forKey: .priv)
		self.x5c = try container.decodeIfPresent([String].self, forKey: .x5c)
		self.crlVersion = try Self.decodeCRLVersion(from: container)
	}

	private static func decodeCRLVersion(from container: KeyedDecodingContainer<CodingKeys>) throws -> Int? {
		guard container.contains(.crlVersion), try !container.decodeNil(forKey: .crlVersion) else {
			return nil
		}
		if let version = try? container.decode(Int.self, forKey: .crlVersion) {
			return version
		}
		let text = try container.decode(String.self, forKey: .crlVersion)
		guard let version = Int(text.trimmingCharacters(in: .whitespaces)) else {
			throw DecodingError.dataCorruptedError(forKey: .crlVersion, in: container,
				debugDescription: "crlVersion '\(text)' is not an integer.")
		}
		return version
	}

	/// `true` if this JWK carries private key material.
	public var containsPrivateKey: Bool { d != nil || priv != nil }

	/// A copy with private key material removed.
	public var publicOnly: JWK {
		var copy = self
		copy.d = nil
		copy.priv = nil
		return copy
	}

	// MARK: Algorithm matching

	/// The signature algorithm implied by this key's type, curve, and `alg`, if supported.
	public var signatureAlgorithm: SignatureAlgorithm? {
		switch (kty, crv, alg) {
		case ("EC", "P-256", nil), ("EC", "P-256", "ES256"): return .es256
		case ("EC", "P-384", nil), ("EC", "P-384", "ES384"): return .es384
		case ("AKP", _, "ML-DSA-65"): return .mlDSA65
		default: return nil
		}
	}

	/**
	 Whether this key may be used to verify signatures made with `algorithm`.

	 Keys whose `use` is present and not `"sig"`, or whose `key_ops` is present without `"verify"`, are excluded.
	 */
	public func canVerify(_ algorithm: SignatureAlgorithm) -> Bool {
		if let use, use != "sig" { return false }
		if let keyOps, !keyOps.contains("verify") { return false }
		return signatureAlgorithm == algorithm
	}

	// MARK: Conversion

	/// Convert to a CryptoKit public key.
	public func publicKey() throws(JOSEError) -> PublicSigningKey {
		switch signatureAlgorithm {
		case .es256:
			let raw = try ecCoordinates(length: 32)
			guard let key = try? P256.Signing.PublicKey(rawRepresentation: raw) else {
				throw .invalidKey("Invalid P-256 point")
			}
			return .p256(key)
		case .es384:
			let raw = try ecCoordinates(length: 48)
			guard let key = try? P384.Signing.PublicKey(rawRepresentation: raw) else {
				throw .invalidKey("Invalid P-384 point")
			}
			return .p384(key)
		case .mlDSA65:
			guard let pub else { throw .invalidKey("Missing 'pub'") }
			let raw = try Base64URL.decode(pub)
			guard let key = try? MLDSA65.PublicKey(rawRepresentation: raw) else {
				throw .invalidKey("Invalid ML-DSA-65 public key")
			}
			return .mlDSA65(key)
		case .other, nil:
			throw .invalidKey("Unsupported key type '\(kty)', curve '\(crv ?? "")', alg '\(alg ?? "")'")
		}
	}

	/// Convert to a CryptoKit private key. Requires `d` (EC) or `priv` (AKP seed).
	public func privateKey() throws(JOSEError) -> PrivateSigningKey {
		switch signatureAlgorithm {
		case .es256:
			guard let d else { throw .invalidKey("Missing 'd'") }
			guard let key = try? P256.Signing.PrivateKey(rawRepresentation: try Base64URL.decode(d)) else {
				throw .invalidKey("Invalid 'd'")
			}
			return .p256(key)
		case .es384:
			guard let d else { throw .invalidKey("Missing 'd'") }
			guard let key = try? P384.Signing.PrivateKey(rawRepresentation: try Base64URL.decode(d)) else {
				throw .invalidKey("Invalid 'd'")
			}
			return .p384(key)
		case .mlDSA65:
			guard let priv else { throw .invalidKey("Missing 'priv'") }
			let seed = try Base64URL.decode(priv)
			guard case .mlDSA65(let publicKey) = try publicKey(),
				  let key = try? MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: publicKey) else {
				throw .invalidKey("Invalid ML-DSA-65 private seed")
			}
			return .mlDSA65(key)
		case .other, nil:
			throw .invalidKey("Unsupported key type '\(kty)'")
		}
	}

	/**
	 Create a JWK for `key`, using its thumbprint as `kid`.

	 - Parameter includePrivate: include the private member (`d` or `priv`). Only for tests and issuer key storage.
	 */
	public init(_ key: PrivateSigningKey, includePrivate: Bool = false) {
		self.init(key.publicKey)
		if includePrivate {
			switch key {
			case .p256(let k): d = Base64URL.encode(k.rawRepresentation)
			case .p384(let k): d = Base64URL.encode(k.rawRepresentation)
			case .mlDSA65(let k): priv = Base64URL.encode(k.seedRepresentation)
			}
		}
	}

	/// Create a public JWK for `key`, using its thumbprint as `kid`.
	public init(_ key: PublicSigningKey) {
		switch key {
		case .p256(let k):
			let raw = k.rawRepresentation
			self.init(kty: "EC", use: "sig", alg: "ES256", crv: "P-256",
					  x: Base64URL.encode(raw.prefix(32)), y: Base64URL.encode(raw.suffix(32)))
		case .p384(let k):
			let raw = k.rawRepresentation
			self.init(kty: "EC", use: "sig", alg: "ES384", crv: "P-384",
					  x: Base64URL.encode(raw.prefix(48)), y: Base64URL.encode(raw.suffix(48)))
		case .mlDSA65(let k):
			self.init(kty: "AKP", use: "sig", alg: "ML-DSA-65", pub: Base64URL.encode(k.rawRepresentation))
		}
		self.kid = try? thumbprint()
	}

	// MARK: Thumbprint

	/**
	 The base64url SHA-256 JWK thumbprint.

	 - EC keys: RFC 7638 over `{"crv","kty","x","y"}`.
	 - AKP keys: RFC 9964 over `{"alg","kty","pub"}`.
	 */
	public func thumbprint() throws(JOSEError) -> String {
		let members: [(String, String?)]
		switch kty {
		case "EC": members = [("crv", crv), ("kty", kty), ("x", x), ("y", y)]
		case "AKP": members = [("alg", alg), ("kty", kty), ("pub", pub)]
		default: throw .invalidKey("Thumbprint not supported for key type '\(kty)'")
		}
		var parts: [String] = []
		for (name, value) in members {
			guard let value else { throw .invalidKey("Missing '\(name)'") }
			parts.append("\"\(name)\":\(try Self.jsonString(value))")
		}
		let canonical = "{" + parts.joined(separator: ",") + "}"
		return Base64URL.encode(Data(SHA256.hash(data: Data(canonical.utf8))))
	}

	// MARK: Private helpers

	private func ecCoordinates(length: Int) throws(JOSEError) -> Data {
		guard let x else { throw .invalidKey("Missing 'x'") }
		guard let y else { throw .invalidKey("Missing 'y'") }
		let xData = try Base64URL.decode(x)
		let yData = try Base64URL.decode(y)
		guard xData.count == length, yData.count == length else {
			throw .invalidKey("EC coordinates must be \(length) bytes")
		}
		return xData + yData
	}

	/// JSON-encode a string member value for the canonical thumbprint input.
	private static func jsonString(_ value: String) throws(JOSEError) -> String {
		let encoder = JSONEncoder()
		encoder.outputFormatting = .withoutEscapingSlashes
		guard let data = try? encoder.encode(value), let string = String(data: data, encoding: .utf8) else {
			throw .invalidKey("Unencodable member value")
		}
		return string
	}
}

/**
 A JSON Web Key Set (RFC 7517 §5).

 Decoding is lenient per entry: keys that fail to decode are skipped rather than failing the whole set.
 */
public struct JWKSet: Codable, Hashable, Sendable {

	public var keys: [JWK]

	public init(keys: [JWK]) {
		self.keys = keys
	}

	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		// Each element decodes independently so one unsupported or malformed key doesn't fail the set.
		self.keys = try container.decode([LossyJWK].self, forKey: .keys).compactMap(\.key)
	}

	/// Keys with the given `kid`.
	public func keys(withID kid: String) -> [JWK] {
		keys.filter { $0.kid == kid }
	}

	private struct LossyJWK: Decodable {
		let key: JWK?
		init(from decoder: any Decoder) throws {
			key = try? JWK(from: decoder)
		}
	}
}
