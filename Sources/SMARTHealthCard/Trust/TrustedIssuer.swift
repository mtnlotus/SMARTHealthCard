//
//  TrustedIssuer.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 12/10/25.
//

import Foundation

/// The VCI `vci-issuers.json` list format.
public struct IssuerDirectory: Codable, Sendable {
	public let participating_issuers: [TrustedIssuer]
}

/**
 A VCI-style directory snapshot: issuers with their published key sets.

 Decoding is lenient per issuer: an issuer entry that fails to decode is skipped, and the rest of the
 directory still loads. Skipped issuers are not trusted, so this fails closed. ``skippedIssuerCount``
 reports how many entries were skipped.
 */
public struct IssuerDirectorySnapshot: Codable, Sendable {
	public let directory: String?
	public let time: String?
	public let issuerInfo: [IssuerInfo]

	/// Number of issuer entries that failed to decode and were skipped. Not encoded.
	public let skippedIssuerCount: Int

	enum CodingKeys: String, CodingKey {
		case directory, time, issuerInfo
	}

	public init(directory: String? = nil, time: String? = nil, issuerInfo: [IssuerInfo]) {
		self.directory = directory
		self.time = time
		self.issuerInfo = issuerInfo
		self.skippedIssuerCount = 0
	}

	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		self.directory = try container.decodeIfPresent(String.self, forKey: .directory)
		self.time = try container.decodeIfPresent(String.self, forKey: .time)
		// Each issuer decodes independently so one malformed entry doesn't discard the whole directory.
		let entries = try container.decode([Lossy<IssuerInfo>].self, forKey: .issuerInfo)
		self.issuerInfo = entries.compactMap(\.value)
		self.skippedIssuerCount = entries.count - issuerInfo.count
	}
}

public struct IssuerInfo: Codable, Hashable, Sendable {
	public var issuer: TrustedIssuer
	public let keys: [JWK]?
	public let lastRetrieved: String?

	public init(issuer: TrustedIssuer, keys: [JWK]? = nil, lastRetrieved: String? = nil) {
		self.issuer = issuer
		self.keys = keys
		self.lastRetrieved = lastRetrieved
	}

	enum CodingKeys: String, CodingKey {
		case issuer, keys, lastRetrieved
	}

	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		self.issuer = try container.decode(TrustedIssuer.self, forKey: .issuer)
		// Like ``JWKSet``, keys decode independently: a malformed key is dropped, not the whole issuer.
		self.keys = try container.decodeIfPresent([Lossy<JWK>].self, forKey: .keys)?.compactMap(\.value)
		self.lastRetrieved = try container.decodeIfPresent(String.self, forKey: .lastRetrieved)
	}
}

/// Decodes a value if possible, or `nil` instead of throwing, so arrays can skip malformed elements.
struct Lossy<Value: Decodable>: Decodable {
	let value: Value?

	init(from decoder: any Decoder) throws {
		value = try? Value(from: decoder)
	}
}

public struct TrustedIssuer: Codable, Hashable, Sendable {
	public let iss: String
	public let canonical_iss: String?
	public let name: String
	public let website: String?
	public var isTrusted: Bool?

	public init(iss: String, canonical_iss: String? = nil, name: String, website: String? = nil, isTrusted: Bool = false) {
		self.iss = iss
		self.canonical_iss = canonical_iss
		self.name = name
		self.website = website
		self.isTrusted = isTrusted
	}
}

/**
 An immutable, `Sendable` lookup of issuers by `iss` (and `canonical_iss`).

 This is the value the verifiers consult; ``TrustManager`` publishes one for UI code.
 */
public struct TrustedIssuerRegistry: Sendable {

	private var issuersByISS: [String: IssuerInfo] = [:]

	public init() {}

	public init(snapshot: IssuerDirectorySnapshot, trusted: Bool = true) {
		add(snapshot: snapshot, trusted: trusted)
	}

	/// All registered issuers, keyed by `iss` and `canonical_iss`.
	public var issuers: [String: IssuerInfo] { issuersByISS }

	public var isEmpty: Bool { issuersByISS.isEmpty }

	public mutating func add(_ info: IssuerInfo) {
		issuersByISS[info.issuer.iss] = info
		if let canonical = info.issuer.canonical_iss {
			issuersByISS[canonical] = info
		}
	}

	public mutating func add(snapshot: IssuerDirectorySnapshot, trusted: Bool = true) {
		for var info in snapshot.issuerInfo {
			info.issuer.isTrusted = trusted
			add(info)
		}
	}

	public func issuer(for iss: String) -> IssuerInfo? {
		issuersByISS[iss]
	}

	/// `true` if `iss` is registered and marked trusted.
	public func isTrusted(_ iss: String) -> Bool {
		issuersByISS[iss]?.issuer.isTrusted == true
	}

	/// Published keys for `iss` from the directory snapshot (may be stale; see ``RemoteKeyProvider``).
	public func keys(for iss: String) -> [JWK] {
		issuersByISS[iss]?.keys ?? []
	}
}
