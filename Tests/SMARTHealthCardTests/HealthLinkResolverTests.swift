//
//  HealthLinkResolverTests.swift
//  SMARTHealthCardTests
//

import Foundation
import ModelsR4
import Testing
@testable import SMARTHealthCard

@Suite struct HealthLinkResolverTests {

	let key = Data((0..<32).map { UInt8($0 * 3) })
	let manifestURL = "https://shl.example.org/manifests/abc"

	func link(flags: Set<HealthLinkPayload.Flag> = [], exp: Date? = nil, url: String? = nil) -> HealthLink {
		HealthLink(payload: HealthLinkPayload(url: url ?? manifestURL, key: key, exp: exp, flags: flags))
	}

	func encrypted(_ data: Data, type: String? = nil, compress: Bool = false) throws -> String {
		try JWE.encrypt(data, key: key, contentType: type, compress: compress).compactSerialization
	}

	// MARK: Direct file (U flag)

	@Test func resolvesIPSDirectFileFixture() async throws {
		let link = try HealthLink(uri: Fixtures.ipsLinkURI())
		let fileURL = link.payload.url + "?recipient=Test%20App"
		let http = MockHTTPClient([fileURL: .text(try Fixtures.ipsEncryptedBundle())])

		let result = try await HealthLinkResolver(httpClient: http).resolve(link, recipient: "Test App")
		#expect(result.manifest == nil)
		#expect(result.files.count == 1)
		let request = try #require(await http.requests.first)
		#expect(request.httpMethod == "GET")
		#expect(request.url?.absoluteString == fileURL)

		// The fixture JWE has no `cty`, so contents are returned undecoded.
		let file = try #require(result.files.first)
		guard case .other(let data) = file.content else {
			Issue.record("Expected raw content, got \(file.contentType)")
			return
		}
		let bundle = try JSONDecoder().decode(ModelsR4.Bundle.self, from: data)
		#expect(bundle.entry?.count == 20)
	}

	@Test func directFileDecodesByCty() async throws {
		let bundleJSON = try Fixtures.data("example-00-a-fhirBundle", "json")
		let link = link(flags: [.directFile])
		let http = MockHTTPClient([manifestURL + "?recipient=App": .text(try encrypted(bundleJSON, type: "application/fhir+json", compress: true))])
		let result = try await HealthLinkResolver(httpClient: http).resolve(link, recipient: "App")
		let file = try #require(result.files.first)
		#expect(file.contentType == .fhirJSON(fhirVersion: nil))
		guard case .fhirResource(let proxy) = file.content, let bundle = proxy.get(if: ModelsR4.Bundle.self) else {
			Issue.record("Expected FHIR bundle")
			return
		}
		#expect(bundle.entry?.count == 4)
	}

	// MARK: Manifest

	@Test func resolvesManifestWithEmbeddedAndLocationFiles() async throws {
		let cardFile = try HealthCardSet(fileData: Fixtures.data("example-00-e-file", "smart-health-card")).fileData()
		let bundleJSON = try Fixtures.data("example-00-a-fhirBundle", "json")
		let access = Data(#"{"aud":"https://ehr.example/fhir","access_token":"tok","expires_in":3600}"#.utf8)
		let manifest = HealthLinkManifest(status: .canChange, files: [
			.init(contentType: "application/smart-health-card", embedded: try encrypted(cardFile, compress: true)),
			.init(contentType: "application/fhir+json;fhirVersion=4.0.1", location: "https://files.example.org/f1",
				  lastUpdated: "2026-01-02T03:04:05Z"),
			.init(contentType: "application/smart-api-access", embedded: try encrypted(access)),
		])
		let http = MockHTTPClient([
			manifestURL: .json(manifest, headers: ["Retry-After": "120"]),
			"https://files.example.org/f1": .text(try encrypted(bundleJSON)),
		])

		let result = try await HealthLinkResolver(httpClient: http)
			.resolve(link(flags: [.longTerm]), recipient: "Clinic", embeddedLengthMax: 5000)
		#expect(result.manifest?.status == .canChange)
		#expect(result.retryAfter == 120)
		#expect(result.files.count == 3)

		guard case .healthCards(let set) = result.files[0].content else { Issue.record("Expected cards"); return }
		#expect(set.verifiableCredential.count == 1)
		guard case .fhirResource = result.files[1].content else { Issue.record("Expected FHIR"); return }
		#expect(result.files[1].lastUpdated == (try Date("2026-01-02T03:04:05Z", strategy: .iso8601)))
		guard case .apiAccess(let token) = result.files[2].content else { Issue.record("Expected API access"); return }
		#expect(token.accessToken == "tok")

		let requests = await http.requests
		#expect(requests.count == 2)
		let post = requests[0]
		#expect(post.httpMethod == "POST")
		#expect(post.value(forHTTPHeaderField: "Content-Type") == "application/json")
		let body = try JSONDecoder().decode(HealthLinkManifestRequest.self, from: try #require(post.httpBody))
		#expect(body == HealthLinkManifestRequest(recipient: "Clinic", passcode: nil, embeddedLengthMax: 5000))
		#expect(requests[1].httpMethod == "GET")
	}

	@Test func sendsPasscode() async throws {
		let http = MockHTTPClient([manifestURL: .json(HealthLinkManifest(files: []))])
		_ = try await HealthLinkResolver(httpClient: http).resolve(link(flags: [.passcode]), recipient: "R", passcode: "secret")
		let body = try JSONDecoder().decode(HealthLinkManifestRequest.self, from: try #require(await http.requests.first?.httpBody))
		#expect(body.passcode == "secret")
	}

	@Test func httpErrorMapping() async throws {
		let cases: [(MockHTTPClient.Response, HealthLinkError)] = [
			(.text(#"{"remainingAttempts":2}"#, status: 401), .invalidPasscode(remainingAttempts: 2)),
			(.text("", status: 401), .invalidPasscode(remainingAttempts: nil)),
			(.text("", status: 404), .linkInactive),
			(.text("", status: 429, headers: ["Retry-After": "30"]), .rateLimited(retryAfter: 30)),
			(.text("", status: 500), .httpStatus(500)),
			(.text("not json"), .invalidManifest("")),
		]
		for (response, expected) in cases {
			let http = MockHTTPClient([manifestURL: response])
			do {
				_ = try await HealthLinkResolver(httpClient: http).resolve(link(flags: [.passcode]), recipient: "R", passcode: "x")
				Issue.record("Expected \(expected)")
			}
			catch {
				if case .invalidManifest = expected, case .invalidManifest = error { continue }
				#expect(error == expected)
			}
		}
	}

	@Test func networkFailure() async throws {
		let http = MockHTTPClient()
		await http.setFailure(for: manifestURL)
		await #expect(throws: HealthLinkError.self) {
			try await HealthLinkResolver(httpClient: http).resolve(link(), recipient: "R")
		}
	}

	// MARK: Local checks before any request

	@Test func refusesBeforeAnyRequest() async throws {
		let http = MockHTTPClient()
		let resolver = HealthLinkResolver(httpClient: http)

		await #expect(throws: HealthLinkError.expired(Date(timeIntervalSince1970: 1000))) {
			try await resolver.resolve(link(exp: Date(timeIntervalSince1970: 1000)), recipient: "R")
		}
		await #expect(throws: HealthLinkError.passcodeRequired) {
			try await resolver.resolve(link(flags: [.passcode]), recipient: "R")
		}
		await #expect(throws: HealthLinkError.passcodeRequired) {
			try await resolver.resolve(link(flags: [.passcode]), recipient: "R", passcode: "")
		}
		let future = HealthLink(payload: HealthLinkPayload(url: manifestURL, key: Base64URL.encode(key), v: 2))
		await #expect(throws: HealthLinkError.unsupportedVersion(2)) {
			try await resolver.resolve(future, recipient: "R")
		}
		await #expect(throws: HealthLinkError.self) {
			try await resolver.resolve(link(url: "http://insecure.example/m"), recipient: "R")
		}
		#expect(await http.requests.isEmpty)
	}

	@Test func refusesStaleOrInsecureLocations() async throws {
		let manifest = HealthLinkManifest(files: [.init(contentType: "application/fhir+json", location: "https://files.example.org/f")])
		let http = MockHTTPClient([manifestURL: .json(manifest)])

		// Simulate the clock advancing past the one-hour location lifetime between manifest and file fetch.
		let clock = Clock()
		var resolver = HealthLinkResolver(httpClient: http)
		resolver.now = { clock.next() }
		resolver.locationLifetime = 1
		await #expect(throws: HealthLinkError.locationExpired) {
			try await resolver.resolve(link(), recipient: "R")
		}

		let insecure = HealthLinkManifest(files: [.init(contentType: "application/fhir+json", location: "http://files.example.org/f")])
		await http.setResponse(.json(insecure), for: manifestURL)
		await #expect(throws: HealthLinkError.invalidFileEntry("'location' must be an https URL")) {
			try await HealthLinkResolver(httpClient: http).resolve(link(), recipient: "R")
		}

		let empty = HealthLinkManifest(files: [.init(contentType: "application/fhir+json")])
		await http.setResponse(.json(empty), for: manifestURL)
		await #expect(throws: HealthLinkError.invalidFileEntry("Missing 'embedded' or 'location'")) {
			try await HealthLinkResolver(httpClient: http).resolve(link(), recipient: "R")
		}
	}

	@Test func refusesBadFiles() async throws {
		let otherKey = Data(repeating: 0xAA, count: 32)
		let wrongKey = try JWE.encrypt(Data("{}".utf8), key: otherKey).compactSerialization
		let compressedSHC2 = try encrypted(Data([1, 2, 3]), type: "application/shc2", compress: true)
		for (contentType, embedded) in [("application/fhir+json", wrongKey),
										("application/shc2", compressedSHC2),
										("application/fhir+json", try encrypted(Data("not json".utf8)))] {
			let manifest = HealthLinkManifest(files: [.init(contentType: contentType, embedded: embedded)])
			let http = MockHTTPClient([manifestURL: .json(manifest)])
			await #expect(throws: HealthLinkError.self) {
				try await HealthLinkResolver(httpClient: http).resolve(link(), recipient: "R")
			}
		}
	}

	@Test func uncompressedSHC2IsReturnedAsBytes() async throws {
		let manifest = HealthLinkManifest(files: [.init(contentType: "application/shc2",
														embedded: try encrypted(Data([1, 2, 3]), type: "application/shc2"))])
		let http = MockHTTPClient([manifestURL: .json(manifest)])
		let result = try await HealthLinkResolver(httpClient: http).resolve(link(), recipient: "R")
		guard case .shc2(let bytes) = result.files.first?.content else { Issue.record("Expected shc2"); return }
		#expect(bytes == Data([1, 2, 3]))
	}

	@Test func retryAfterParsing() throws {
		func response(_ value: String?) -> HTTPURLResponse {
			HTTPURLResponse(url: URL(string: "https://x.example")!, statusCode: 200, httpVersion: nil,
							headerFields: value.map { ["Retry-After": $0] })!
		}
		#expect(HealthLinkResolver.retryAfter(response(nil)) == nil)
		#expect(HealthLinkResolver.retryAfter(response("60")) == 60)
		#expect(HealthLinkResolver.retryAfter(response("-5")) == 0)
		#expect(HealthLinkResolver.retryAfter(response("Wed, 21 Oct 2015 07:28:00 GMT")) == 0)  // in the past
		#expect(HealthLinkResolver.retryAfter(response("garbage")) == nil)
	}
}

/// A clock that advances one hour on every read.
private final class Clock: @unchecked Sendable {
	private let lock = NSLock()
	private var current = Date(timeIntervalSince1970: 1_800_000_000)

	func next() -> Date {
		lock.lock()
		defer { lock.unlock() }
		current += 3600
		return current
	}
}
