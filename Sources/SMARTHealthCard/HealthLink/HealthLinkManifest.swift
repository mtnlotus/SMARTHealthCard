//
//  HealthLinkManifest.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 12/28/25.
//

import Foundation
import ModelsR4

/**
 A SMART Health Link manifest.
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/links-specification.html#manifest-response
 */
public struct HealthLinkManifest: Codable, Sendable {

	/// Whether the manifest's files may change.
	public enum Status: Codable, Hashable, Sendable {
		case finalized
		case canChange
		case noLongerValid
		case other(String)

		public init(from decoder: any Decoder) throws {
			switch try decoder.singleValueContainer().decode(String.self) {
			case "finalized": self = .finalized
			case "can-change": self = .canChange
			case "no-longer-valid": self = .noLongerValid
			case let value: self = .other(value)
			}
		}

		public func encode(to encoder: any Encoder) throws {
			var container = encoder.singleValueContainer()
			switch self {
			case .finalized: try container.encode("finalized")
			case .canChange: try container.encode("can-change")
			case .noLongerValid: try container.encode("no-longer-valid")
			case .other(let value): try container.encode(value)
			}
		}
	}

	/// A file listed in the manifest.
	public struct File: Codable, Hashable, Sendable {

		/// The raw `contentType` value.
		public let contentType: String

		/// A short-lived (≤ 1 hour) URL returning the JWE with `content-type: application/jose`.
		public let location: String?

		/// The compact JWE, inline.
		public let embedded: String?

		/// When the file last changed (ISO 8601).
		public let lastUpdated: String?

		public init(contentType: String, location: String? = nil, embedded: String? = nil, lastUpdated: String? = nil) {
			self.contentType = contentType
			self.location = location
			self.embedded = embedded
			self.lastUpdated = lastUpdated
		}

		/// The parsed content type.
		public var type: HealthLinkContentType { HealthLinkContentType(contentType) }

		/// `lastUpdated` as a `Date`, if present and valid.
		public var lastUpdatedDate: Date? {
			lastUpdated.flatMap { try? Date($0, strategy: .iso8601) }
		}
	}

	/// FHIR.Base
	public let id: String?

	/// FHIR.Base
	public let `extension`: [Extension]?

	public let status: Status?

	/// Optional FHIR List with metadata about the files.
	public let list: List?

	public let files: [File]?

	public init(status: Status? = nil, list: List? = nil, files: [File]?) {
		self.id = nil
		self.extension = nil
		self.status = status
		self.list = list
		self.files = files
	}
}

/// Content types that may appear in a SMART Health Link manifest or JWE `cty`.
public enum HealthLinkContentType: Hashable, Sendable {
	/// `application/smart-health-card`
	case smartHealthCard
	/// `application/smart-api-access`
	case smartAPIAccess
	/// `application/fhir+json`, with optional `fhirVersion` parameter (assume 4.0.1 if absent).
	case fhirJSON(fhirVersion: String?)
	/// `application/shc2` (SHC2 proposal).
	case shc2
	case other(String)

	public init(_ value: String) {
		let parts = value.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }
		let mediaType = parts.first?.lowercased() ?? ""
		switch mediaType {
		case "application/smart-health-card": self = .smartHealthCard
		case "application/smart-api-access": self = .smartAPIAccess
		case "application/shc2": self = .shc2
		case "application/fhir+json":
			let version = parts.dropFirst().first { $0.lowercased().hasPrefix("fhirversion=") }
				.map { String($0.dropFirst("fhirversion=".count)) }
			self = .fhirJSON(fhirVersion: version)
		default: self = .other(value)
		}
	}
}

/// The body of a manifest request.
public struct HealthLinkManifestRequest: Codable, Hashable, Sendable {
	/// A short description of the recipient, shown to the sharer.
	public var recipient: String
	/// Required when the link has the `P` flag.
	public var passcode: String?
	/// Upper bound on `embedded` length; larger files are returned via `location`.
	public var embeddedLengthMax: Int?

	public init(recipient: String, passcode: String? = nil, embeddedLengthMax: Int? = nil) {
		self.recipient = recipient
		self.passcode = passcode
		self.embeddedLengthMax = embeddedLengthMax
	}
}

/// SMART App Launch access details shared via `application/smart-api-access`.
public struct SMARTAPIAccess: Codable, Hashable, Sendable {
	public let aud: String
	public let accessToken: String
	public let expiresIn: Int?
	public let scope: String?
	public let tokenType: String?

	enum CodingKeys: String, CodingKey {
		case aud
		case accessToken = "access_token"
		case expiresIn = "expires_in"
		case scope
		case tokenType = "token_type"
	}
}
