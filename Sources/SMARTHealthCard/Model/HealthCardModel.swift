//
//  HealthCardModel.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 11/19/25.
//

import CoreGraphics
import Foundation
import Observation
import OSLog

/**
 Observable UI state for SMART Health Card(s) opened from a QR code, a compact JWS, or a `.smart-health-card` file.

 Parsing happens synchronously when an input property is set, so ``healthCardPayload`` is available immediately.
 Signature verification runs asynchronously via ``HealthCardVerifier``; results appear in ``verifications``. Setting a
 new input or calling ``clear()`` cancels any in-flight verification so stale results are never published.
 */
@MainActor @Observable
public final class HealthCardModel {

	// MARK: Configuration

	/// Trusted issuer directories. Setting this re-verifies the current card(s).
	public var trustManager: TrustManager? {
		didSet { startVerification() }
	}

	/// Source of issuer keys not found in the trust directory; `nil` disables network key retrieval.
	public var keyProvider: (any IssuerKeyProvider)? = HealthCardModel.sharedKeyProvider

	/// Source of revocation lists; `nil` disables revocation checking.
	public var revocationProvider: (any RevocationListProvider)? = HealthCardModel.sharedRevocationProvider

	/// Shared default providers so key and CRL caches are reused across models.
	public static let sharedKeyProvider = RemoteKeyProvider()
	public static let sharedRevocationProvider = RemoteRevocationListProvider()

	// MARK: Init

	public init(trustManager: TrustManager? = nil) {
		self.trustManager = trustManager
	}

	public init(numericSerialization: String?, trustManager: TrustManager? = nil) {
		self.trustManager = trustManager
		self.numericSerialization = numericSerialization
		loadNumeric()
	}

	public init(compactSerialization: String?, trustManager: TrustManager? = nil) {
		self.trustManager = trustManager
		self.compactSerialization = compactSerialization
		loadCompact()
	}

	// MARK: Inputs

	/// Set by apps after a new health card is opened and read, to trigger view updates.
	public var didOpenHealthCard: Bool = false

	/// A `shc:/` numeric QR value.
	public var numericSerialization: String? {
		didSet { loadNumeric() }
	}

	/// A compact JWS.
	public var compactSerialization: String? {
		didSet { loadCompact() }
	}

	/// The contents of a `.smart-health-card` file; every credential is loaded.
	public var healthCardSet: HealthCardSet? {
		didSet { load(credentials: healthCardSet?.verifiableCredential) }
	}

	@available(*, deprecated, renamed: "healthCardSet")
	public var heathCardSet: HealthCardSet? {
		get { healthCardSet }
		set { healthCardSet = newValue }
	}

	// MARK: Parsed state

	/// Parsed JWS for each credential, in input order.
	public private(set) var jwsList: [JWS] = []

	/// Decoded payload for each credential, in input order.
	public private(set) var payloads: [HealthCardPayload] = []

	/// Verification results for each credential, in input order. Empty while verification is pending.
	public private(set) var verifications: [HealthCardVerification] = []

	/// `true` while verification is in progress.
	public private(set) var isVerifying = false

	public private(set) var messages: [ErrorMessage] = []

	/// The first credential's JWS.
	public var jws: JWS? { jwsList.first }

	public var jwsHeader: JWSHeader? { jws?.header }

	/// The first credential's payload.
	public var healthCardPayload: HealthCardPayload? { payloads.first }

	/// The first credential's verification result.
	public var verification: HealthCardVerification? { verifications.first }

	/// `true`/`false` once the first credential's signature has been checked; `nil` while pending or not applicable.
	public var hasVerifiedSignature: Bool? { verification?.isSignatureValid }

	/// JWS character count of the numeric QR value (each character is two digits).
	public var jwsCharacterCount: Int {
		guard let numericSerialization else { return 0 }
		return String(numericSerialization.trimmingPrefix(SHCNumeric.prefix)).count / 2
	}

	// MARK: QR code

	/// A QR code for the first credential (error correction L, per common SHC practice for capacity).
	public var qrCodeImage: CGImage? {
		guard let jws, let numeric = try? SHCNumeric.encode(jws.compactSerialization) else { return nil }
		return QRCode.image(for: numeric, correctionLevel: .low)
	}

	public var qrCodeImageAsPNG: Data? {
		qrCodeImage.flatMap(QRCode.pngData(for:))
	}

	// MARK: Actions

	public func clear() {
		verificationTask?.cancel()
		verificationTask = nil
		jwsList = []
		payloads = []
		verifications = []
		isVerifying = false
		messages = []
	}

	public func addMessage(_ message: String) {
		messages.append(.init(message: message))
	}

	public func addMessage(_ error: Error) {
		messages.append(.init(error: error))
	}

	/// Wait for any in-flight verification to finish.
	public func waitForVerification() async {
		await verificationTask?.value
	}

	// MARK: Private

	@ObservationIgnored private var verificationTask: Task<Void, Never>?
	@ObservationIgnored private var generation = 0

	private func loadNumeric() {
		guard let numericSerialization else { return load(credentials: nil) }
		do {
			load(credentials: [try SHCNumeric.decode(numericSerialization)])
		}
		catch {
			clear()
			addMessage(error)
		}
	}

	private func loadCompact() {
		load(credentials: compactSerialization.map { [$0] })
	}

	private func load(credentials: [String]?) {
		clear()
		guard let credentials else { return }
		for credential in credentials {
			do {
				let jws = try JWS(compactSerialization: credential.trimmingCharacters(in: .whitespacesAndNewlines))
				let payload = try HealthCardVerifier.decodePayload(jws.payload)
				jwsList.append(jws)
				payloads.append(payload)
			}
			catch {
				addMessage(error)
			}
		}
		startVerification()
	}

	private func startVerification() {
		verificationTask?.cancel()
		verifications = []
		guard !jwsList.isEmpty else {
			isVerifying = false
			return
		}

		generation += 1
		let generation = generation
		let jwsList = jwsList
		let verifier = HealthCardVerifier(registry: trustManager?.registry ?? TrustedIssuerRegistry(),
										  keyProvider: keyProvider, revocationProvider: revocationProvider)
		isVerifying = true
		verificationTask = Task { [weak self] in
			var results: [HealthCardVerification] = []
			var errors: [Error] = []
			for jws in jwsList {
				do {
					results.append(try await verifier.verify(jws))
				}
				catch {
					errors.append(error)
				}
			}
			guard let self, !Task.isCancelled, self.generation == generation else { return }
			self.verifications = results
			self.isVerifying = false
			errors.forEach(self.addMessage)
			for result in results where !result.isSignatureValid {
				self.addMessage("Signature could not be verified for issuer \(result.payload.iss)")
			}
		}
	}
}
