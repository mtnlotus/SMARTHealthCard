//
//  HealthCardModelTests.swift
//  SMARTHealthCardTests
//

import CoreGraphics
import Foundation
import Testing
@testable import SMARTHealthCard

@MainActor @Suite struct HealthCardModelTests {

	func trustManager() throws -> TrustManager {
		let manager = TrustManager()
		try manager.addIssuerDirectory(data: Fixtures.data("vci-directory", "json"), name: "test")
		return manager
	}

	func offlineModel(trustManager: TrustManager? = nil) -> HealthCardModel {
		let model = HealthCardModel(trustManager: trustManager)
		model.keyProvider = nil
		model.revocationProvider = nil
		return model
	}

	@Test func loadsNumericQRAndVerifies() async throws {
		let model = offlineModel(trustManager: try trustManager())
		model.numericSerialization = try Fixtures.exampleQR()

		// Parsing is synchronous.
		#expect(model.healthCardPayload?.iss == Fixtures.exampleIssuer)
		#expect(model.jws?.compactSerialization == (try Fixtures.exampleJWS()))
		#expect(model.jwsHeader?.kid == Fixtures.exampleKid)
		#expect(model.jwsCharacterCount == (try Fixtures.exampleJWS()).count)
		#expect(model.fhirResources.count == 4)
		#expect(model.issuerName == "SMART Health Card Example Issuer")
		#expect(model.issueDate != nil)
		#expect(model.expiresDate == nil)

		await model.waitForVerification()
		#expect(model.isVerifying == false)
		#expect(model.hasVerifiedSignature == true)
		#expect(model.verification?.isValid == true)
		#expect(model.messages.isEmpty)
	}

	@Test func loadsAllCredentialsFromFile() async throws {
		let model = offlineModel(trustManager: try trustManager())
		let second = try Fixtures.signCard(Fixtures.examplePayload())
		model.healthCardSet = HealthCardSet(verifiableCredential: [try Fixtures.exampleJWS(), second.compactSerialization])
		#expect(model.payloads.count == 2)
		#expect(model.fhirResources.count == 8)
		await model.waitForVerification()
		#expect(model.verifications.count == 2)
		#expect(model.verifications.allSatisfy { $0.isValid })
	}

	@Test func deprecatedHeathCardSetAliasStillWorks() async throws {
		let model = offlineModel()
		let set = try HealthCardSet(fileData: Fixtures.data("example-00-e-file", "smart-health-card"))
		model.heathCardSet = set
		#expect(model.healthCardSet == set)
		#expect(model.payloads.count == 1)
	}

	@Test func untrustedIssuerShowsHostName() async throws {
		let model = offlineModel()
		model.compactSerialization = try Fixtures.exampleJWS()
		#expect(model.issuerName == "spec.smarthealth.cards")
		await model.waitForVerification()
		#expect(model.hasVerifiedSignature == false)  // no directory and no network
		#expect(!model.messages.isEmpty)
	}

	@Test func settingTrustManagerReverifies() async throws {
		let model = offlineModel()
		model.compactSerialization = try Fixtures.exampleJWS()
		await model.waitForVerification()
		#expect(model.verification?.isValid == false)

		model.trustManager = try trustManager()
		await model.waitForVerification()
		#expect(model.verification?.isValid == true)
	}

	@Test func clearCancelsAndResets() async throws {
		let model = offlineModel(trustManager: try trustManager())
		model.compactSerialization = try Fixtures.exampleJWS()
		model.clear()
		await model.waitForVerification()
		#expect(model.jws == nil)
		#expect(model.healthCardPayload == nil)
		#expect(model.verifications.isEmpty)
		#expect(model.messages.isEmpty)
		#expect(model.isVerifying == false)
	}

	@Test func invalidInputAddsMessage() async throws {
		let model = offlineModel()
		model.numericSerialization = "shc:/99"
		#expect(model.jws == nil)
		#expect(model.messages.count == 1)

		model.compactSerialization = "a.b"
		#expect(model.jws == nil)
		#expect(model.messages.count == 1)

		model.numericSerialization = nil
		#expect(model.messages.isEmpty)
	}

	@Test func initializersLoadImmediately() async throws {
		let byNumeric = HealthCardModel(numericSerialization: try Fixtures.exampleQR())
		byNumeric.keyProvider = nil
		#expect(byNumeric.healthCardPayload != nil)
		let byCompact = HealthCardModel(compactSerialization: try Fixtures.exampleJWS())
		#expect(byCompact.healthCardPayload != nil)
		byNumeric.clear()
		byCompact.clear()
	}

	@Test func qrCodeImage() async throws {
		let model = offlineModel()
		#expect(model.qrCodeImage == nil)
		model.compactSerialization = try Fixtures.exampleJWS()
		let image = try #require(model.qrCodeImage)
		#expect(image.width > 100)
		let png = try #require(model.qrCodeImageAsPNG)
		#expect(png.prefix(4) == Data([0x89, 0x50, 0x4E, 0x47]))
	}
}

@MainActor @Suite struct TrustManagerTests {

	@Test func loadsDirectoryData() throws {
		let manager = TrustManager()
		try manager.addIssuerDirectory(data: Fixtures.data("vci-directory", "json"))
		#expect(manager.isTrusted(iss: Fixtures.exampleIssuer))
		#expect(manager.isTrusted(iss: "https://spec.smarthealth.cards/examples/canonical-issuer"))
		#expect(!manager.isTrusted(iss: "https://other.example"))
		#expect(!manager.isTrusted(iss: nil))
		#expect(manager.issuerName(iss: Fixtures.exampleIssuer) == "SMART Health Card Example Issuer")
		#expect(manager.issuer(iss: Fixtures.exampleIssuer)?.keys?.count == 1)
		#expect(manager.issuerMap.count == 2)
	}

	@Test func loadsDirectoryFromFileURL() async throws {
		let manager = TrustManager()
		try await manager.addIssuerDirectory(contentsOf: Fixtures.url("vci-directory", "json"))
		#expect(manager.isTrusted(iss: Fixtures.exampleIssuer))
	}

	@Test func loadsFromBundleAndReportsMissingFiles() async throws {
		let manager = TrustManager()
		try await manager.addIssuerDirectories(fileNames: ["TestData/vci-directory"], bundle: .module)
		#expect(manager.isTrusted(iss: Fixtures.exampleIssuer))

		await #expect(throws: TrustError.directoryNotFound("missing")) {
			try await manager.addIssuerDirectories(fileNames: ["missing"], bundle: .module)
		}
	}

	@Test func invalidDirectoryThrows() {
		let manager = TrustManager()
		#expect(throws: TrustError.invalidDirectory("bad")) {
			try manager.addIssuerDirectory(data: Data("[]".utf8), name: "bad")
		}
	}

	@Test func addIssuerManually() {
		let manager = TrustManager()
		manager.addIssuer(IssuerInfo(issuer: TrustedIssuer(iss: "https://a.example", name: "A")))
		#expect(manager.issuer(iss: "https://a.example") != nil)
		#expect(!manager.isTrusted(iss: "https://a.example"))  // not marked trusted
	}
}
