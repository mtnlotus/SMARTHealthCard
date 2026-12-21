//
//  Revocation.swift
//  SMARTHealthCard
//
//  SMART Health Card revocation lists (CRLs).
//  See https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html#revocation
//

import Foundation

/**
 A SMART Health Card revocation list, published at `<iss>/.well-known/crl/<kid>.json`.

 Each entry in `rids` is either a revocation identifier, or `rid.timestamp`: a card with that `rid` is revoked only if
 it was issued (`nbf`) before `timestamp` (seconds since 1970).
 */
public struct RevocationList: Codable, Hashable, Sendable {

	public let kid: String
	public let method: String
	public let ctr: Int
	public let rids: [String]

	public init(kid: String, method: String = "rid", ctr: Int, rids: [String]) {
		self.kid = kid
		self.method = method
		self.ctr = ctr
		self.rids = rids
	}

	/// Whether a card with revocation id `rid` issued at `nbf` is revoked by this list.
	public func isRevoked(rid: String, issuedAt nbf: Date?) -> Bool {
		for entry in rids {
			let parts = entry.split(separator: ".", maxSplits: 1)
			guard parts.first.map(String.init) == rid else { continue }
			guard parts.count == 2 else { return true }
			guard let timestamp = TimeInterval(parts[1]) else { return true }
			// A card with no issuance time cannot be shown to pre-date the cutoff; treat as revoked.
			guard let nbf else { return true }
			if nbf.timeIntervalSince1970 < timestamp { return true }
		}
		return false
	}
}

/// A source of issuer revocation lists.
public protocol RevocationListProvider: Sendable {
	/// Return the CRL for (`iss`, `kid`). `minimumVersion` is the key's `crlVersion`; cached lists older than it
	/// must be refreshed.
	func revocationList(iss: String, kid: String, minimumVersion: Int) async throws -> RevocationList
}

/// Fetches and caches CRLs over https, refreshing when a key's `crlVersion` exceeds the cached `ctr`.
public actor RemoteRevocationListProvider: RevocationListProvider {

	private let httpClient: any HTTPClient
	private var cache: [String: RevocationList] = [:]

	public init(httpClient: any HTTPClient = URLSessionHTTPClient()) {
		self.httpClient = httpClient
	}

	public func revocationList(iss: String, kid: String, minimumVersion: Int) async throws -> RevocationList {
		let cacheKey = iss + "#" + kid
		if let cached = cache[cacheKey], cached.ctr >= minimumVersion {
			return cached
		}
		guard let encodedKid = kid.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
			  let url = URL(string: "\(iss)/.well-known/crl/\(encodedKid).json"), url.isHTTPS else {
			throw HealthCardError.invalidIssuerURL(iss)
		}
		let (data, response) = try await httpClient.send(URLRequest(url: url))
		guard response.statusCode == 200 else {
			throw HealthCardError.revocationListUnavailable("HTTP \(response.statusCode) from \(url.absoluteString)")
		}
		guard let list = try? JSONDecoder().decode(RevocationList.self, from: data), list.kid == kid else {
			throw HealthCardError.revocationListUnavailable("Invalid CRL from \(url.absoluteString)")
		}
		cache[cacheKey] = list
		return list
	}
}
