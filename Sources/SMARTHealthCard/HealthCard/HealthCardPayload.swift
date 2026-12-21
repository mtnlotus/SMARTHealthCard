/*
 See the LICENSE.txt file for this sample’s licensing information.

 Abstract:
 The payload for a SMART Health Card.
 */

import Foundation
import ModelsR4

/**
 The JWS payload of a SMART Health Card.
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html#health-cards-are-encoded-as-compact-serialization-json-web-signatures-jws
 */
public struct HealthCardPayload: Codable, Sendable {

	/// The verifiable-credential type every SMART Health Card must include.
	public static let healthCardType = "https://smarthealth.cards#health-card"

	public struct VC: Codable, Sendable {

		/// Credential types; must include ``HealthCardPayload/healthCardType``.
		public let type: [String]

		public let credentialSubject: CredentialSubject

		/// Revocation identifier (≤ 24 base64url characters), if the issuer supports revocation.
		public let rid: String?

		public init(type: [String], credentialSubject: CredentialSubject, rid: String? = nil) {
			self.type = type
			self.credentialSubject = credentialSubject
			self.rid = rid
		}
	}

	/// The issuer URL (https, no trailing slash).
	public let iss: String

	/// Issuance time ("not before"), seconds since 1970.
	public let nbf: Double?

	/// Expiration time, seconds since 1970.
	public let exp: Double?

	/// The verifiable credential.
	public let vc: VC

	public init(iss: String, nbf: Double?, exp: Double? = nil, vc: VC) {
		self.iss = iss
		self.nbf = nbf
		self.exp = exp
		self.vc = vc
	}
}

public struct CredentialSubject: Codable, Sendable {

	public let fhirVersion: String

	public let fhirBundle: ModelsR4.Bundle?

	public init(fhirVersion: String, fhirBundle: ModelsR4.Bundle?) {
		self.fhirVersion = fhirVersion
		self.fhirBundle = fhirBundle
	}
}

public extension HealthCardPayload {

	var issuer: String { iss }

	/// Issuance date, from `nbf`.
	var issueDate: Date? { nbf.map { Date(timeIntervalSince1970: $0) } }

	/// Expiration date, from `exp`.
	var expiresDate: Date? { exp.map { Date(timeIntervalSince1970: $0) } }

	/// The FHIR resources in the bundle, in entry order.
	var fhirResources: [any Resource] {
		vc.credentialSubject.fhirBundle?.entry?.compactMap { $0.resource?.get() } ?? []
	}
}
