//
//  SHC2Verifier.swift
//  SHC2
//
//  Authentication of SHC2 cards (spec/auth.md) and linked records (spec/linked-records.md).
//

import CryptoKit
import Foundation
import SMARTHealthCard

/// Signed-card algorithm identifiers (`alg_id`).
public enum SHC2Algorithm {
	public static let mlDSA65: UInt8 = 1
	public static let es256: UInt8 = 2   // reserved, not active
	public static let ed25519: UInt8 = 3 // reserved, not active
	public static let es384: UInt8 = 4

	/// The JOSE algorithm for an *active* `alg_id`.
	public static func signatureAlgorithm(_ algorithmID: UInt8) -> SignatureAlgorithm? {
		switch algorithmID {
		case mlDSA65: return .mlDSA65
		case es384: return .es384
		default: return nil
		}
	}
}

/// Result of checking a hash-listed card against issuer evidence.
public enum SHC2HashListStatus: Equatable, Sendable {
	/// The issuer lists the card as active.
	case listed(asOf: Date)
	/// The issuer explicitly revoked the card.
	case revoked(asOf: Date)
	/// The issuer's evidence does not list the card. Not proof of revocation.
	case notListed(asOf: Date?)
	/// No usable evidence (not provisioned, stale, or unreachable). Membership is unresolved.
	case unavailable(String)
	/// The list's signature, type, or claims failed verification.
	case badListSignature(String)
	/// The list uses an algorithm not permitted by policy.
	case unsupportedAlgorithm(String)
}

/// Authentication outcome for an SHC2 card.
public enum SHC2AuthStatus: Equatable, Sendable {
	case unsigned
	/// The inline signature verified.
	case signatureValid(algorithm: SignatureAlgorithm, keyID: String?)
	/// Signed with an `alg_id` that is reserved, unknown, or not allowed by policy. Shown as a caution, not a forgery.
	case unsupportedAlgorithm(UInt8)
	/// Every candidate key failed to verify the signature.
	case badSignature
	/// No eligible key matched the key reference.
	case keyNotFound
	/// Keys could not be retrieved.
	case keyUnavailable(String)
	/// Hash-listed card.
	case hashList(SHC2HashListStatus)

	/// `true` for a verified signature or an active hash-list entry.
	public var isAuthenticated: Bool {
		switch self {
		case .signatureValid: return true
		case .hashList(.listed): return true
		default: return false
		}
	}
}

/// Whether a linked record's signature commits to the scanned card.
public enum SHC2BindingStatus: Equatable, Sendable {
	/// Not a linked-record check.
	case notApplicable
	/// Signed and bound to exactly the scanned card body.
	case boundToCard
	/// Validly signed, but bound to nothing or to a different card: "Signed by <iss>, but not issued for this card".
	case signedButNotForThisCard
	/// The linked record's signature did not verify, so binding is meaningless.
	case notVerified
}

/// The result of verifying one SHC2 card.
public struct SHC2Verification: Sendable {
	public let card: SHC2Card
	public let auth: SHC2AuthStatus
	public let binding: SHC2BindingStatus
	/// The wrapper issuer (bare form), if any.
	public let issuer: String?
	/// `true` if ``issuer`` is in the verifier's trusted set.
	public let isIssuerTrusted: Bool
	/// Decoded contents, if the codec is supported and authentication did not fail.
	public let contents: SHC2Contents?
	/// Why contents were not decoded, if they weren't.
	public let contentsError: String?
}

/**
 Verifies SHC2 cards.

 Authentication always completes before any codec runs. Policy defaults follow the proposal: QR cards accept
 ML-DSA-65 and ES384; linked records accept ML-DSA-65 only; hash-list buckets accept ML-DSA-65 only.
 */
public struct SHC2Verifier: Sendable {

	/// Retrieves `https://<iss>/.well-known/jwks.json`. `nil` disables network key retrieval.
	public var keyProvider: (any IssuerKeyProvider)?

	/// Locally supplied keys: used for `key-hint` references, and for `iss-kid` references when ``pinnedKeysIssuer``
	/// matches the card's issuer.
	public var pinnedKeys: JWKSet?
	public var pinnedKeysIssuer: String?

	/// Issuers (bare form) the deployment trusts.
	public var trustedIssuers: Set<String> = []

	public var allowedAlgorithms: Set<UInt8> = [SHC2Algorithm.mlDSA65, SHC2Algorithm.es384]
	public var allowedLinkedAlgorithms: Set<UInt8> = [SHC2Algorithm.mlDSA65]
	public var allowedBucketAlgorithms: Set<SignatureAlgorithm> = [.mlDSA65]

	/// Offline evidence for hash-listed cards; consulted before any online lookup.
	public var evidenceStore: SHC2EvidenceStore?

	/// Online hash-list lookup. `nil` (the default) disables network lookups that reveal a digest prefix.
	public var hashListLookup: SHC2HashListLookup?

	public var codecs = SHC2CodecRegistry()

	/// Maximum number of candidate keys tried per key reference.
	public var maxKeyCandidates = 4

	public init(keyProvider: (any IssuerKeyProvider)? = RemoteKeyProvider(), pinnedKeys: JWKSet? = nil,
				pinnedKeysIssuer: String? = nil, trustedIssuers: Set<String> = []) {
		self.keyProvider = keyProvider
		self.pinnedKeys = pinnedKeys
		self.pinnedKeysIssuer = pinnedKeysIssuer.map(SHC2Issuer.normalize)
		self.trustedIssuers = Set(trustedIssuers.map(SHC2Issuer.normalize))
	}

	// MARK: Cards

	/// Verify a scanned card (QR or link text).
	public func verify(text: String, at date: Date = .now) async throws(SHC2Error) -> SHC2Verification {
		await verify(try SHC2Card(text: text), at: date)
	}

	/// Verify a scanned card.
	public func verify(_ card: SHC2Card, at date: Date = .now) async -> SHC2Verification {
		let auth = await authenticate(card, allowed: allowedAlgorithms, at: date)
		return finish(card, auth: auth, binding: .notApplicable)
	}

	/**
	 Verify an `application/shc2` linked record retrieved through a SMART Health Link carried by `scannedCard`.

	 The record must be signed with an algorithm in ``allowedLinkedAlgorithms`` and bound (`bind_kind = 1`) to
	 `SHA-256(scannedCard.body)`.
	 */
	public func verifyLinkedRecord(_ data: Data, scannedCard: SHC2Card, at date: Date = .now) async throws(SHC2Error)
		-> SHC2Verification {
		let record = try SHC2Card(bytes: data)
		let auth = await authenticate(record, allowed: allowedLinkedAlgorithms, at: date)

		let binding: SHC2BindingStatus
		if case .signatureValid = auth, case .signed(_, _, let bind, _) = record.authentication {
			binding = bind == .card(sha256: scannedCard.body.sha256) ? .boundToCard : .signedButNotForThisCard
		}
		else {
			binding = .notVerified
		}
		return finish(record, auth: auth, binding: binding)
	}

	/// Verify every `application/shc2` file in a resolved link against the scanned card.
	public func verifyLinkedRecords(in resolution: HealthLinkResolution, scannedCard: SHC2Card,
									at date: Date = .now) async -> [Result<SHC2Verification, SHC2Error>] {
		var results: [Result<SHC2Verification, SHC2Error>] = []
		for file in resolution.files {
			guard case .shc2(let data) = file.content else { continue }
			do {
				results.append(.success(try await verifyLinkedRecord(data, scannedCard: scannedCard, at: date)))
			}
			catch {
				results.append(.failure(error))
			}
		}
		return results
	}

	// MARK: Authentication

	func authenticate(_ card: SHC2Card, allowed: Set<UInt8>, at date: Date) async -> SHC2AuthStatus {
		switch card.authentication {
		case .unsigned:
			return .unsigned
		case .hashListed(let issuer, _):
			guard let digest = card.hashListDigest else { return .hashList(.unavailable("No digest")) }
			return .hashList(await checkHashList(issuer: issuer, digest: digest, at: date))
		case .signed(let algorithmID, let keyReference, _, let signature):
			guard allowed.contains(algorithmID), let algorithm = SHC2Algorithm.signatureAlgorithm(algorithmID) else {
				return .unsupportedAlgorithm(algorithmID)
			}
			// ES384 signatures must be exactly 96 bytes (r || s).
			if algorithm == .es384, signature.count != 96 {
				return .badSignature
			}
			guard let input = card.signingInput else { return .badSignature }

			let candidates: [JWK]
			switch await candidateKeys(for: keyReference, algorithm: algorithm) {
			case .success(let keys): candidates = keys
			case .failure(let status): return status
			}
			guard !candidates.isEmpty else { return .keyNotFound }

			for jwk in candidates.prefix(maxKeyCandidates) {
				guard let key = try? jwk.publicKey() else { continue }
				if key.isValidSignature(signature, for: input) {
					return .signatureValid(algorithm: algorithm, keyID: jwk.kid ?? (try? jwk.thumbprint()))
				}
			}
			return .badSignature
		}
	}

	private func candidateKeys(for keyReference: SHC2KeyReference,
							   algorithm: SignatureAlgorithm) async -> Result<[JWK], SHC2AuthStatus> {
		switch keyReference {
		case .keyHint(let hint):
			let keys = (pinnedKeys?.keys ?? []).filter { jwk in
				guard jwk.canVerify(algorithm), let key = try? jwk.publicKey() else { return false }
				return Self.keyHint(key) == hint
			}
			return .success(keys)

		case .issuerKeyID(let issuer, let kidPrefix):
			let keySet: JWKSet
			if let pinnedKeys, pinnedKeysIssuer == issuer {
				keySet = pinnedKeys
			}
			else if let keyProvider {
				do {
					keySet = try await keyProvider.keySet(for: SHC2Issuer.url(issuer))
				}
				catch {
					return .failure(.keyUnavailable(error.localizedDescription))
				}
			}
			else {
				return .failure(.keyNotFound)
			}
			let keys = keySet.keys.filter { jwk in
				guard jwk.canVerify(algorithm), let kid = jwk.kid ?? (try? jwk.thumbprint()) else { return false }
				return Self.kidPrefix(kid) == kidPrefix
			}
			return .success(keys)
		}
	}

	private func checkHashList(issuer: String, digest: Data, at date: Date) async -> SHC2HashListStatus {
		if let evidenceStore, let status = await evidenceStore.status(issuer: issuer, digest: digest, at: date) {
			return status
		}
		guard let hashListLookup else {
			return .unavailable("No evidence is provisioned for \(issuer)")
		}
		return await hashListLookup.check(issuer: issuer, digest: digest, verifier: self, at: date)
	}

	private func finish(_ card: SHC2Card, auth: SHC2AuthStatus, binding: SHC2BindingStatus) -> SHC2Verification {
		let issuer = card.issuer
		var contents: SHC2Contents?
		var contentsError: String?
		switch auth {
		case .badSignature, .hashList(.badListSignature):
			contentsError = "Authentication failed; contents were not decoded"
		default:
			do {
				contents = try codecs.decode(card.body)
				if contents == nil { contentsError = "Unsupported codec \(card.body.codec)" }
			}
			catch {
				contentsError = "Unable to decode contents: \(error.localizedDescription)"
			}
		}
		return SHC2Verification(card: card, auth: auth, binding: binding, issuer: issuer,
								isIssuerTrusted: issuer.map(trustedIssuers.contains) ?? false,
								contents: contents, contentsError: contentsError)
	}

	// MARK: Key identifiers

	/// `SHA-256(UTF-8(kid))[0..8]`
	public static func kidPrefix(_ kid: String) -> Data {
		Data(SHA256.hash(data: Data(kid.utf8)).prefix(8))
	}

	/// `SHA-256(raw public key)[0..8]`
	public static func keyHint(_ key: PublicSigningKey) -> Data {
		Data(SHA256.hash(data: key.rawPublicKey).prefix(8))
	}

	// MARK: Signing (tests and issuer tooling)

	/// Create signed card bytes.
	public static func sign(body: SHC2CardBody, key: PrivateSigningKey, keyReference: SHC2KeyReference,
							binding: SHC2Binding = .none) throws(JOSEError) -> Data {
		let algorithmID: UInt8
		switch key.algorithm {
		case .mlDSA65: algorithmID = SHC2Algorithm.mlDSA65
		case .es384: algorithmID = SHC2Algorithm.es384
		default: throw .unsupportedAlgorithm(key.algorithm.rawValue)
		}
		let input = SHC2Card.signingInput(algorithmID: algorithmID, keyReference: keyReference, binding: binding, body: body)
		let signature = try key.signature(for: input)
		return SHC2Card.encode(body: body, authentication: .signed(algorithmID: algorithmID, keyReference: keyReference,
																   binding: binding, signature: signature))
	}
}

extension SHC2AuthStatus: Error {}
