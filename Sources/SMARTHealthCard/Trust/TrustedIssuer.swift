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

/// A VCI-style directory snapshot: issuers with their published key sets.
public struct IssuerDirectorySnapshot: Codable, Sendable {
	public let directory: String?
	public let time: String?
	public let issuerInfo: [IssuerInfo]

	public init(directory: String? = nil, time: String? = nil, issuerInfo: [IssuerInfo]) {
		self.directory = directory
		self.time = time
		self.issuerInfo = issuerInfo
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
