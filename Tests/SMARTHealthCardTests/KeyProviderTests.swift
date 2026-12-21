//
//  KeyProviderTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct KeyProviderTests {

	let iss = "https://issuer.example.org"
	var jwksURL: String { iss + "/.well-known/jwks.json" }

	@Test func staticProvider() async throws {
		let keys = try Fixtures.examplePublicKeySet()
		let provider = StaticKeyProvider(keySets: [iss: keys])
		#expect(try await provider.keySet(for: iss) == keys)
		await #expect(throws: HealthCardError.self) { try await provider.keySet(for: "https://other.example") }

		// A static provider can stand in for the network in the verifier.
		let verifier = HealthCardVerifier(keyProvider: StaticKeyProvider(keySets: [Fixtures.exampleIssuer: keys]))
		#expect(try await verifier.verify(compactSerialization: Fixtures.exampleJWS()).signature == .valid)
	}

	@Test func remoteProviderErrors() async throws {
		let http = MockHTTPClient([jwksURL: .text("", status: 500)])
		let provider = RemoteKeyProvider(httpClient: http)
		await #expect(throws: HealthCardError.keyRetrievalFailed("HTTP 500 from \(jwksURL)")) {
			try await provider.keySet(for: iss)
		}

		await http.setResponse(.text("not json"), for: jwksURL)
		await #expect(throws: HealthCardError.keyRetrievalFailed("Invalid JWKS from \(jwksURL)")) {
			try await provider.keySet(for: iss)
		}

		await #expect(throws: HealthCardError.invalidIssuerURL("http://issuer.example.org")) {
			try await provider.keySet(for: "http://issuer.example.org")
		}
		#expect(await http.requestedURLs.count == 2)  // no request for the http issuer
	}

	@Test func remoteProviderCacheExpiresAndClears() async throws {
		let http = MockHTTPClient([jwksURL: .json(try Fixtures.examplePublicKeySet())])
		let noCache = RemoteKeyProvider(httpClient: http, cacheLifetime: 0)
		_ = try await noCache.keySet(for: iss)
		_ = try await noCache.keySet(for: iss)
		#expect(await http.requestedURLs.count == 2)

		let cached = RemoteKeyProvider(httpClient: http)
		_ = try await cached.keySet(for: iss)
		await cached.clearCache()
		_ = try await cached.keySet(for: iss)
		#expect(await http.requestedURLs.count == 4)
	}

	@Test func revocationProviderRejectsMismatchedList() async throws {
		let http = MockHTTPClient(["\(iss)/.well-known/crl/k1.json": .json(RevocationList(kid: "other", ctr: 1, rids: []))])
		let provider = RemoteRevocationListProvider(httpClient: http)
		await #expect(throws: HealthCardError.self) {
			try await provider.revocationList(iss: iss, kid: "k1", minimumVersion: 1)
		}
	}

	@Test func revocationProviderRefreshesWhenVersionIncreases() async throws {
		let url = "\(iss)/.well-known/crl/k1.json"
		let http = MockHTTPClient([url: .json(RevocationList(kid: "k1", ctr: 1, rids: []))])
		let provider = RemoteRevocationListProvider(httpClient: http)
		_ = try await provider.revocationList(iss: iss, kid: "k1", minimumVersion: 1)
		_ = try await provider.revocationList(iss: iss, kid: "k1", minimumVersion: 1)
		#expect(await http.requestedURLs.count == 1)

		await http.setResponse(.json(RevocationList(kid: "k1", ctr: 2, rids: ["x"])), for: url)
		let list = try await provider.revocationList(iss: iss, kid: "k1", minimumVersion: 2)
		#expect(list.rids == ["x"])
		#expect(await http.requestedURLs.count == 2)
	}

	@Test func joseErrorDescriptions() {
		let errors: [JOSEError] = [
			.invalidBase64URL, .invalidSegmentCount(expected: 3, found: 2), .invalidHeader("x"), .unsupportedAlgorithm("x"),
			.unsupportedEncryption("x"), .unsupportedCompression("x"), .invalidKey("x"), .compressionFailed,
			.sizeLimitExceeded(limit: 1), .decryptionFailed, .encryptionFailed, .signingFailed,
		]
		for error in errors {
			#expect(error.errorDescription?.isEmpty == false)
		}
		#expect(TrustError.directoryNotFound("x").errorDescription?.isEmpty == false)
		#expect(TrustError.invalidDirectory("x").errorDescription?.isEmpty == false)
	}
}
