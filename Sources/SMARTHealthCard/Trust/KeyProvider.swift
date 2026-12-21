//
//  KeyProvider.swift
//  SMARTHealthCard
//

import Foundation
import OSLog

/// A source of an issuer's published verification keys.
public protocol IssuerKeyProvider: Sendable {
	/// Return the issuer's current key set. `iss` has already been validated as an https URL.
	func keySet(for iss: String) async throws -> JWKSet
}

/// A fixed in-memory key provider, useful for tests and offline/pinned deployments.
public struct StaticKeyProvider: IssuerKeyProvider {

	public var keySets: [String: JWKSet]

	public init(keySets: [String: JWKSet]) {
		self.keySets = keySets
	}

	public func keySet(for iss: String) async throws -> JWKSet {
		guard let keySet = keySets[iss] else {
			throw HealthCardError.keyRetrievalFailed("No keys for \(iss)")
		}
		return keySet
	}
}

/**
 Fetches `<iss>/.well-known/jwks.json` over https and caches the result per issuer.

 Caching *keys* (rather than verification results) means each card is still verified individually, and a key that
 an issuer removes (e.g. after compromise) stops verifying once the cache entry expires.
 */
public actor RemoteKeyProvider: IssuerKeyProvider {

	private let httpClient: any HTTPClient
	private let cacheLifetime: TimeInterval
	private var cache: [String: (keySet: JWKSet, fetched: Date)] = [:]

	public init(httpClient: any HTTPClient = URLSessionHTTPClient(), cacheLifetime: TimeInterval = 24 * 60 * 60) {
		self.httpClient = httpClient
		self.cacheLifetime = cacheLifetime
	}

	public func keySet(for iss: String) async throws -> JWKSet {
		if let cached = cache[iss], Date.now.timeIntervalSince(cached.fetched) < cacheLifetime {
			return cached.keySet
		}
		guard let url = URL(string: iss + "/.well-known/jwks.json"), url.isHTTPS else {
			throw HealthCardError.invalidIssuerURL(iss)
		}

		var request = URLRequest(url: url)
		request.setValue("application/json", forHTTPHeaderField: "Accept")
		let (data, response) = try await httpClient.send(request)
		guard response.statusCode == 200 else {
			throw HealthCardError.keyRetrievalFailed("HTTP \(response.statusCode) from \(url.absoluteString)")
		}
		let keySet: JWKSet
		do {
			keySet = try JSONDecoder().decode(JWKSet.self, from: data)
		}
		catch {
			throw HealthCardError.keyRetrievalFailed("Invalid JWKS from \(url.absoluteString)")
		}
		cache[iss] = (keySet, .now)
		Logger.verification.debug("Fetched \(keySet.keys.count) keys for \(iss)")
		return keySet
	}

	/// Remove all cached key sets.
	public func clearCache() {
		cache.removeAll()
	}
}
