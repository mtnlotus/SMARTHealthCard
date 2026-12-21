//
//  SigningKeys.swift
//  SMARTHealthCard
//
//  Algorithm-agile wrappers over CryptoKit signature keys.
//

import Foundation
import CryptoKit

/**
 A public key that can verify signatures for one ``SignatureAlgorithm``.

 ECDSA signatures are the fixed-length raw `r || s` form used by JOSE (64 bytes for P-256, 96 bytes for P-384).
 ML-DSA-65 uses pure FIPS 204 with an empty context string (RFC 9964).
 */
public enum PublicSigningKey: Sendable {
	case p256(P256.Signing.PublicKey)
	case p384(P384.Signing.PublicKey)
	case mlDSA65(MLDSA65.PublicKey)

	public var algorithm: SignatureAlgorithm {
		switch self {
		case .p256: return .es256
		case .p384: return .es384
		case .mlDSA65: return .mlDSA65
		}
	}

	/**
	 Raw public key bytes: uncompressed SEC1 (`0x04 || x || y`) for EC keys, the FIPS 204 encoding for ML-DSA.
	 */
	public var rawPublicKey: Data {
		switch self {
		case .p256(let key): return key.x963Representation
		case .p384(let key): return key.x963Representation
		case .mlDSA65(let key): return key.rawRepresentation
		}
	}

	/// Returns `true` if `signature` is a valid signature over `message`. Malformed signatures return `false`.
	public func isValidSignature(_ signature: some DataProtocol, for message: some DataProtocol) -> Bool {
		switch self {
		case .p256(let key):
			guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
			return key.isValidSignature(sig, for: message)
		case .p384(let key):
			guard let sig = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
			return key.isValidSignature(sig, for: message)
		case .mlDSA65(let key):
			return key.isValidSignature(signature, for: message)
		}
	}
}

/**
 A private key that can create signatures for one ``SignatureAlgorithm``.

 Intended for tests and issuer tooling; verifiers only need ``PublicSigningKey``.
 */
public enum PrivateSigningKey: Sendable {
	case p256(P256.Signing.PrivateKey)
	case p384(P384.Signing.PrivateKey)
	case mlDSA65(MLDSA65.PrivateKey)

	/// Generate a new random key for `algorithm`.
	public static func generate(_ algorithm: SignatureAlgorithm) throws(JOSEError) -> PrivateSigningKey {
		switch algorithm {
		case .es256: return .p256(P256.Signing.PrivateKey())
		case .es384: return .p384(P384.Signing.PrivateKey())
		case .mlDSA65:
			guard let key = try? MLDSA65.PrivateKey() else { throw .signingFailed }
			return .mlDSA65(key)
		case .other(let value):
			throw .unsupportedAlgorithm(value)
		}
	}

	public var algorithm: SignatureAlgorithm { publicKey.algorithm }

	public var publicKey: PublicSigningKey {
		switch self {
		case .p256(let key): return .p256(key.publicKey)
		case .p384(let key): return .p384(key.publicKey)
		case .mlDSA65(let key): return .mlDSA65(key.publicKey)
		}
	}

	/// Sign `message`, returning raw `r || s` for ECDSA or the FIPS 204 signature for ML-DSA.
	public func signature(for message: some DataProtocol) throws(JOSEError) -> Data {
		do {
			switch self {
			case .p256(let key): return try key.signature(for: message).rawRepresentation
			case .p384(let key): return try key.signature(for: message).rawRepresentation
			case .mlDSA65(let key): return try key.signature(for: message)
			}
		}
		catch {
			throw .signingFailed
		}
	}
}
