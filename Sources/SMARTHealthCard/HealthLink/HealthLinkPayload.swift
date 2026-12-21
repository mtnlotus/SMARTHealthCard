//
//  HealthLinkPayload.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 12/28/25.
//

import Foundation

/**
 The decoded payload of a SMART Health Link (`shlink:/<base64url JSON>`).
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/links-specification.html#construct-a-smart-health-link-payload
 */
public struct HealthLinkPayload: Codable, Hashable, Sendable {

	/// SHL flags. Unknown flag characters are ignored, per the specification.
	public enum Flag: Character, CaseIterable, Comparable, Sendable {
		/// Long-term use; manifest contents may change over time.
		case longTerm = "L"
		/// A passcode is required to resolve the link.
		case passcode = "P"
		/// `url` points directly to a single encrypted file retrievable with GET.
		case directFile = "U"

		public static func < (lhs: Flag, rhs: Flag) -> Bool { lhs.rawValue < rhs.rawValue }
	}

	/// The highest protocol version this implementation understands.
	public static let supportedVersion = 1

	/// Manifest URL (or file URL with the `U` flag).
	public var url: String

	/// 43-character base64url encoding of the 32-byte decryption key.
	public var key: String

	/// Optional expiration, seconds since 1970.
	public var exp: Int64?

	/// Single-character flags in alphabetical order, e.g. `"LP"`.
	public var flag: String?

	/// Short description of the shared data (≤ 80 characters).
	public var label: String?

	/// Protocol version; `nil` means 1.
	public var v: Int?

	public init(url: String, key: String, exp: Int64? = nil, flag: String? = nil, label: String? = nil, v: Int? = nil) {
		self.url = url
		self.key = key
		self.exp = exp
		self.flag = flag
		self.label = label
		self.v = v
	}

	/// Create a payload with a set of flags, written in alphabetical order.
	public init(url: String, key: Data, exp: Date? = nil, flags: Set<Flag> = [], label: String? = nil) {
		self.init(url: url, key: Base64URL.encode(key), exp: exp.map { Int64($0.timeIntervalSince1970) },
				  flag: flags.isEmpty ? nil : String(flags.sorted().map(\.rawValue)), label: label)
	}

	// MARK: Derived values

	public var flags: Set<Flag> {
		Set((flag ?? "").compactMap(Flag.init(rawValue:)))
	}

	public var version: Int { v ?? 1 }

	public var expirationDate: Date? {
		exp.map { Date(timeIntervalSince1970: TimeInterval($0)) }
	}

	public func isExpired(at date: Date = .now) -> Bool {
		guard let expirationDate else { return false }
		return expirationDate <= date
	}

	/// The decoded 32-byte AES-256-GCM key.
	public func keyData() throws(HealthLinkError) -> Data {
		guard key.count == 43, let data = try? Base64URL.decode(key), data.count == 32 else {
			throw .invalidPayload("'key' must be 43 base64url characters encoding 32 bytes")
		}
		return data
	}

	/**
	 Validate the payload against the specification.

	 Checks the key, an https `url`, `label` length, flag combinations, and that the version is supported.
	 */
	public func validate() throws(HealthLinkError) {
		_ = try keyData()
		guard let url = URL(string: url), url.isHTTPS, url.host() != nil else {
			throw .invalidPayload("'url' must be an https URL")
		}
		if let label, label.count > 80 {
			throw .invalidPayload("'label' must be at most 80 characters")
		}
		if flags.contains(.directFile) && flags.contains(.passcode) {
			throw .invalidPayload("Flags 'U' and 'P' cannot be combined")
		}
		guard version <= Self.supportedVersion else {
			throw .unsupportedVersion(version)
		}
	}
}
