//
//  HealthCardVerifier.swift
//  SMARTHealthCard
//
//  Verification of SMART Health Cards 1.x.
//

import Foundation
import ModelsR4
import OSLog

/**
 The outcome of verifying one SMART Health Card JWS.

 Signature validity and issuer trust are reported separately: a valid signature only proves the card was signed by
 a key published at `iss`; ``issuerTrust`` says whether that issuer is in a trusted directory.
 */
public struct HealthCardVerification: Sendable {

	public enum SignatureStatus: Equatable, Sendable {
		/// The signature verified with an issuer key whose `kid` matched.
		case valid
		/// A matching key was found but the signature did not verify.
		case invalid
		/// No key with the header `kid` is published by the issuer.
		case keyNotFound
		/// Keys could not be retrieved (network failure, invalid JWKS, ...).
		case keyUnavailable(String)
	}

	public enum IssuerTrust: Equatable, Sendable {
		/// The issuer is in a trusted directory.
		case trusted(name: String)
		/// The issuer is not in any trusted directory.
		case untrusted
	}

	public enum Validity: Equatable, Sendable {
		case valid
		/// `exp` is in the past.
		case expired(Date)
		/// `nbf` is in the future (beyond the allowed clock skew).
		case notYetValid(Date)
	}

	public enum RevocationStatus: Equatable, Sendable {
		/// The issuer's CRL was checked and does not revoke this card.
		case notRevoked
		/// The issuer's CRL revokes this card.
		case revoked
		/// Revocation does not apply (no `rid`, or the key has no `crlVersion`) or no provider was configured.
		case notChecked
		/// A CRL applies but could not be retrieved.
		case unavailable(String)
	}

	/// Violations of the SMART Health Cards specification. Any issue makes the card invalid.
	public enum ConformanceIssue: Equatable, Sendable {
		case unsupportedAlgorithm(String)
		case missingCompression
		case missingKeyID
		case invalidIssuerURL
		case missingHealthCardType
		case missingFHIRBundle
		case bundleNotCollection
		case keyIDNotThumbprint
		case invalidKey(String)
	}

	public let jws: JWS
	public let payload: HealthCardPayload
	public let signature: SignatureStatus
	public let issuerTrust: IssuerTrust
	public let validity: Validity
	public let revocation: RevocationStatus
	public let issues: [ConformanceIssue]

	/// `true` if the signature verified, the issuer is trusted, the card is in its validity period, it is not revoked,
	/// and it conforms to the specification.
	public var isValid: Bool {
		guard signature == .valid, case .trusted = issuerTrust, validity == .valid, issues.isEmpty else { return false }
		return revocation != .revoked
	}

	/// `true` if the signature verified, regardless of issuer trust.
	public var isSignatureValid: Bool { signature == .valid }
}

/**
 Verifies SMART Health Cards.

 Keys are looked up first in the trusted ``registry`` snapshot; if no key with the card's `kid` is found there and a
 ``keyProvider`` is configured, the issuer's live `/.well-known/jwks.json` is consulted. Issuer *trust* is decided only by
 the registry.
 */
public struct HealthCardVerifier: Sendable {

	public var registry: TrustedIssuerRegistry
	public var keyProvider: (any IssuerKeyProvider)?
	public var revocationProvider: (any RevocationListProvider)?

	/// Tolerance applied to `nbf` for clocks that run slightly behind the issuer's.
	public var clockSkew: TimeInterval = 5 * 60

	/// Require `kid` to equal the RFC 7638 thumbprint of the signing key, as the specification mandates.
	public var requireThumbprintKeyID = true

	/// Limit on decompressed payload size.
	public var maxPayloadBytes = DecompressionLimit.healthCard

	public init(registry: TrustedIssuerRegistry = TrustedIssuerRegistry(),
				keyProvider: (any IssuerKeyProvider)? = RemoteKeyProvider(),
				revocationProvider: (any RevocationListProvider)? = nil) {
		self.registry = registry
		self.keyProvider = keyProvider
		self.revocationProvider = revocationProvider
	}

	// MARK: Entry points

	/// Verify a compact JWS string.
	public func verify(compactSerialization: String, at date: Date = .now) async throws(HealthCardError) -> HealthCardVerification {
		let jws: JWS
		do {
			jws = try JWS(compactSerialization: compactSerialization.trimmingCharacters(in: .whitespacesAndNewlines),
						  maxPayloadBytes: maxPayloadBytes)
		}
		catch {
			throw .jose(error)
		}
		return try await verify(jws, at: date)
	}

	/// Verify a `shc:/` numeric QR value.
	public func verify(qrCode: String, at date: Date = .now) async throws(HealthCardError) -> HealthCardVerification {
		try await verify(compactSerialization: try SHCNumeric.decode(qrCode), at: date)
	}

	/// Verify every credential in a `.smart-health-card` file.
	public func verify(_ set: HealthCardSet, at date: Date = .now) async throws(HealthCardError) -> [HealthCardVerification] {
		var results: [HealthCardVerification] = []
		for jws in try set.jwsList(maxPayloadBytes: maxPayloadBytes) {
			results.append(try await verify(jws, at: date))
		}
		return results
	}

	/**
	 Verify a parsed JWS.

	 Throws only if the payload is not a SMART Health Card; all other problems are reported in the result.
	 */
	public func verify(_ jws: JWS, at date: Date = .now) async throws(HealthCardError) -> HealthCardVerification {
		let payload = try Self.decodePayload(jws.payload)
		var issues = Self.conformanceIssues(header: jws.header, payload: payload)

		// Signature
		var signature: HealthCardVerification.SignatureStatus = .keyNotFound
		var signingKey: JWK?
		if let kid = jws.header.kid, jws.header.alg == .es256, !issues.contains(.invalidIssuerURL) {
			switch await findKey(iss: payload.iss, kid: kid) {
			case .success(let key):
				signingKey = key
				do {
					signature = jws.isValidSignature(using: try key.publicKey()) ? .valid : .invalid
				}
				catch {
					signature = .invalid
					issues.append(.invalidKey(error.localizedDescription))
				}
				if requireThumbprintKeyID, (try? key.thumbprint()) != kid {
					issues.append(.keyIDNotThumbprint)
				}
				if key.containsPrivateKey || key.use.map({ $0 != "sig" }) == true || key.signatureAlgorithm != .es256 {
					issues.append(.invalidKey("Issuer key must be a public EC P-256 signing key"))
				}
			case .failure(let status):
				signature = status
			}
		}

		// Trust
		let issuerTrust: HealthCardVerification.IssuerTrust
		if let info = registry.issuer(for: payload.iss), info.issuer.isTrusted == true {
			issuerTrust = .trusted(name: info.issuer.name)
		}
		else {
			issuerTrust = .untrusted
		}

		// Validity period
		let validity: HealthCardVerification.Validity
		if let exp = payload.expiresDate, exp < date {
			validity = .expired(exp)
		}
		else if let nbf = payload.issueDate, nbf > date.addingTimeInterval(clockSkew) {
			validity = .notYetValid(nbf)
		}
		else {
			validity = .valid
		}

		// Revocation (only meaningful once the signature is known to be good)
		var revocation: HealthCardVerification.RevocationStatus = .notChecked
		if signature == .valid, let rid = payload.vc.rid, let key = signingKey, let kid = key.kid,
		   let crlVersion = key.crlVersion, let revocationProvider {
			do {
				let list = try await revocationProvider.revocationList(iss: payload.iss, kid: kid, minimumVersion: crlVersion)
				revocation = list.isRevoked(rid: rid, issuedAt: payload.issueDate) ? .revoked : .notRevoked
			}
			catch {
				revocation = .unavailable(error.localizedDescription)
			}
		}

		let result = HealthCardVerification(jws: jws, payload: payload, signature: signature, issuerTrust: issuerTrust,
											validity: validity, revocation: revocation, issues: issues)
		Logger.verification.debug("Verified card from \(payload.iss): signature=\(String(describing: signature)), valid=\(result.isValid)")
		return result
	}

	// MARK: Helpers

	static func decodePayload(_ data: Data) throws(HealthCardError) -> HealthCardPayload {
		do {
			return try JSONDecoder().decode(HealthCardPayload.self, from: data)
		}
		catch {
			throw .invalidPayload(String(describing: error))
		}
	}

	static func conformanceIssues(header: JWSHeader, payload: HealthCardPayload) -> [HealthCardVerification.ConformanceIssue] {
		var issues: [HealthCardVerification.ConformanceIssue] = []
		if header.alg != .es256 { issues.append(.unsupportedAlgorithm(header.alg.rawValue)) }
		if header.zip != JWSHeader.deflate { issues.append(.missingCompression) }
		if header.kid == nil { issues.append(.missingKeyID) }
		if !isValidIssuerURL(payload.iss) { issues.append(.invalidIssuerURL) }
		if !payload.vc.type.contains(HealthCardPayload.healthCardType) { issues.append(.missingHealthCardType) }
		if let bundle = payload.vc.credentialSubject.fhirBundle {
			if bundle.type.value != .collection { issues.append(.bundleNotCollection) }
		}
		else {
			issues.append(.missingFHIRBundle)
		}
		return issues
	}

	/// `iss` must be an absolute https URL with no trailing slash.
	static func isValidIssuerURL(_ iss: String) -> Bool {
		guard let url = URL(string: iss), url.isHTTPS, url.host() != nil, !iss.hasSuffix("/") else { return false }
		return url.query() == nil && url.fragment() == nil
	}

	private func findKey(iss: String, kid: String) async -> Result<JWK, HealthCardVerification.SignatureStatus> {
		if let key = registry.keys(for: iss).first(where: { $0.kid == kid }) {
			return .success(key)
		}
		guard let keyProvider else {
			return .failure(.keyNotFound)
		}
		do {
			let keySet = try await keyProvider.keySet(for: iss)
			guard let key = keySet.keys(withID: kid).first else {
				return .failure(.keyNotFound)
			}
			return .success(key)
		}
		catch {
			return .failure(.keyUnavailable(error.localizedDescription))
		}
	}
}

extension HealthCardVerification.SignatureStatus: Error {}
