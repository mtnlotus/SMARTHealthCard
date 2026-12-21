//
//  HealthLinkTests.swift
//  SMARTHealthCardTests
//
//  Created by David Carlson on 12/28/25.
//

import CoreGraphics
import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct HealthLinkPayloadTests {

	@Test func parsesBareLink() throws {
		let link = try HealthLink(uri: Fixtures.ipsLinkURI())
		#expect(link.payload == (try Fixtures.ipsPayload()))
		#expect(link.viewerPrefix == nil)
		#expect(link.payload.flags == [.longTerm, .directFile])
		#expect(link.payload.label == "Demo SHL for IPS_IG-bundle-01")
		#expect(link.payload.version == 1)
		#expect(try link.payload.keyData().count == 32)
	}

	@Test func parsesViewerURL() throws {
		let link = try HealthLink(uri: Fixtures.ipsViewerURL())
		#expect(link.viewerPrefix == "https://viewer.tcpdev.org/shlink.html")
		#expect(link.payload == (try Fixtures.ipsPayload()))
		#expect(link.absoluteString.hasPrefix("https://viewer.tcpdev.org/shlink.html#shlink:/"))
	}

	@Test func uriRoundTrip() throws {
		let payload = HealthLinkPayload(url: "https://shl.example.org/manifests/abc", key: Data(repeating: 9, count: 32),
										exp: Date(timeIntervalSince1970: 1_900_000_000), flags: [.passcode, .longTerm],
										label: "My records")
		#expect(payload.flag == "LP")   // alphabetical
		let link = HealthLink(payload: payload)
		#expect(link.uri.hasPrefix("shlink:/"))
		let parsed = try HealthLink(uri: link.uri)
		#expect(parsed.payload == payload)
		#expect(link.viewerURL(prefix: "https://viewer.example/") == "https://viewer.example/#" + link.uri)
		#expect(parsed.payload.expirationDate == Date(timeIntervalSince1970: 1_900_000_000))
	}

	@Test func unknownFlagsAndPropertiesAreIgnored() throws {
		let json = #"{"url":"https://a.example/m","key":"\#(Base64URL.encode(Data(count: 32)))","flag":"LXZ","_ext":1}"#
		let link = try HealthLink(uri: "shlink:/" + Base64URL.encode(Data(json.utf8)))
		#expect(link.payload.flags == [.longTerm])
	}

	@Test(arguments: [
		("https://a.example/m", 32, "U", nil as String?, nil as Int?, "U and P"),
		("https://a.example/m", 16, nil, nil, nil, "short key"),
		("http://a.example/m", 32, nil, nil, nil, "http url"),
		("https://a.example/m", 32, nil, String(repeating: "x", count: 81), nil, "long label"),
		("https://a.example/m", 32, nil, nil, 2, "future version"),
	])
	func validationFailures(url: String, keyLength: Int, flag: String?, label: String?, v: Int?, _ reason: String) {
		let payload = HealthLinkPayload(url: url, key: Base64URL.encode(Data(count: keyLength)),
										flag: reason == "U and P" ? "PU" : flag, label: label, v: v)
		#expect(throws: HealthLinkError.self, "\(reason)") {
			try payload.validate()
		}
	}

	@Test func unsupportedVersionError() {
		let payload = HealthLinkPayload(url: "https://a.example/m", key: Base64URL.encode(Data(count: 32)), v: 2)
		#expect(throws: HealthLinkError.unsupportedVersion(2)) { try payload.validate() }
	}

	@Test(arguments: ["", "https://example.org", "shlink:/!!!", "shlink:/" + Base64URL.encode(Data("[]".utf8))])
	func rejectsInvalidLinks(_ text: String) {
		#expect(throws: HealthLinkError.self) {
			try HealthLink(uri: text)
		}
	}

	@Test func expiration() {
		let payload = HealthLinkPayload(url: "https://a.example/m", key: "k", exp: 1000)
		#expect(payload.isExpired(at: Date(timeIntervalSince1970: 1000)))
		#expect(!payload.isExpired(at: Date(timeIntervalSince1970: 999)))
		#expect(!HealthLinkPayload(url: "https://a.example/m", key: "k").isExpired())
	}

	@Test func qrCodeUsesECCLevelM() throws {
		let link = try HealthLink(uri: Fixtures.ipsLinkURI())
		let image = try #require(link.qrCodeImage(scale: 1))
		// Version/size depends on ECC level: M produces a larger symbol than L for the same text.
		let lowImage = try #require(QRCode.image(for: link.absoluteString, correctionLevel: .low, scale: 1))
		#expect(image.width > lowImage.width)
	}

	@Test func errorDescriptions() {
		let errors: [HealthLinkError] = [
			.invalidLink("x"), .invalidPayload("x"), .unsupportedVersion(2), .expired(.now), .passcodeRequired,
			.invalidPasscode(remainingAttempts: 3), .invalidPasscode(remainingAttempts: nil), .linkInactive,
			.rateLimited(retryAfter: 5), .httpStatus(500), .invalidManifest("x"), .invalidFileEntry("x"),
			.locationExpired, .invalidFile("x"), .network("x"),
		]
		for error in errors {
			#expect(error.errorDescription?.isEmpty == false)
		}
		#expect(HealthLinkError.invalidPasscode(remainingAttempts: 3).errorDescription?.contains("3") == true)
	}
}

@Suite struct HealthLinkManifestTests {

	@Test func decodesSpecManifest() throws {
		let manifest = try JSONDecoder().decode(HealthLinkManifest.self, from: Fixtures.data("shl-manifest", "json"))
		#expect(manifest.status == .finalized)
		let files = try #require(manifest.files)
		#expect(files.count == 3)
		#expect(files[0].type == .smartHealthCard)
		#expect(files[0].location != nil)
		#expect(files[1].embedded != nil)
		#expect(files[2].type == .fhirJSON(fhirVersion: "4.0.1"))
		#expect(files[2].lastUpdatedDate == Date(timeIntervalSince1970: 1_741_534_186))
	}

	@Test func statusValues() throws {
		let decode = { (s: String) in try JSONDecoder().decode(HealthLinkManifest.Status.self, from: Data("\"\(s)\"".utf8)) }
		#expect(try decode("can-change") == .canChange)
		#expect(try decode("no-longer-valid") == .noLongerValid)
		#expect(try decode("paused") == .other("paused"))
		let encoded = try JSONEncoder().encode([HealthLinkManifest.Status.canChange, .noLongerValid, .other("x"), .finalized])
		#expect(String(decoding: encoded, as: UTF8.self) == #"["can-change","no-longer-valid","x","finalized"]"#)
	}

	@Test func contentTypes() {
		#expect(HealthLinkContentType("application/smart-health-card") == .smartHealthCard)
		#expect(HealthLinkContentType("application/smart-api-access") == .smartAPIAccess)
		#expect(HealthLinkContentType("application/fhir+json") == .fhirJSON(fhirVersion: nil))
		#expect(HealthLinkContentType("Application/FHIR+JSON; fhirVersion=4.0.1") == .fhirJSON(fhirVersion: "4.0.1"))
		#expect(HealthLinkContentType("application/shc2") == .shc2)
		#expect(HealthLinkContentType("text/plain") == .other("text/plain"))
	}

	@Test func requestEncoding() throws {
		let request = HealthLinkManifestRequest(recipient: "Dr. Smith", passcode: "1234", embeddedLengthMax: 1000)
		let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any]
		#expect(json?["recipient"] as? String == "Dr. Smith")
		#expect(json?["passcode"] as? String == "1234")
		#expect(json?["embeddedLengthMax"] as? Int == 1000)
	}
}
