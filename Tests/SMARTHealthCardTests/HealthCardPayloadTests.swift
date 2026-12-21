//
//  HealthCardPayloadTests.swift
//  SMARTHealthCardTests
//

import Foundation
import ModelsR4
import Testing
@testable import SMARTHealthCard

@Suite struct HealthCardPayloadTests {

	@Test func decodesExamplePayloadWithFHIRModels() throws {
		let payload = try JSONDecoder().decode(HealthCardPayload.self,
											   from: Fixtures.data("example-00-b-jws-payload-expanded", "json"))
		#expect(payload.iss == Fixtures.exampleIssuer)
		#expect(payload.issuer == payload.iss)
		#expect(payload.vc.type.contains(HealthCardPayload.healthCardType))
		#expect(payload.vc.credentialSubject.fhirVersion == "4.0.1")
		#expect(payload.vc.rid == "MKyCxh7p6uQ")
		#expect(payload.issueDate == payload.nbf.map(Date.init(timeIntervalSince1970:)))
		#expect(payload.expiresDate == nil)

		let resources = payload.fhirResources
		#expect(resources.count == 4)
		#expect(resources[0] is Patient)
		#expect(resources[1] is Immunization)
		let patient = try #require(resources[0] as? Patient)
		#expect(patient.name?.first?.family?.value?.string == "Anyperson")
	}

	@Test func decodesIPSBundle() throws {
		let bundle = try JSONDecoder().decode(ModelsR4.Bundle.self, from: Fixtures.data("IPS_IG-bundle-01", "json"))
		#expect(bundle.type.value == .document)
		#expect(bundle.entry?.count == 20)
		#expect(bundle.entry?.first?.resource?.get() is Composition)
	}

	@Test func fhirModelsDepthLimitRejectsDeeplyNestedInput() throws {
		// A crafted extension chain deeper than FHIRModels' default limit (64) must fail, not exhaust the stack.
		var ext = #"{"url":"x","valueString":"y"}"#
		for _ in 0..<100 {
			ext = #"{"url":"x","extension":[\#(ext)]}"#
		}
		let json = #"{"resourceType":"Patient","extension":[\#(ext)]}"#
		#expect(throws: (any Error).self) {
			try JSONDecoder().decode(Patient.self, from: Data(json.utf8))
		}
	}

	@Test func payloadRoundTripsThroughCodable() throws {
		let payload = HealthCardPayload(
			iss: "https://example.org",
			nbf: 1_700_000_000,
			exp: 1_800_000_000,
			vc: .init(type: [HealthCardPayload.healthCardType],
					  credentialSubject: CredentialSubject(fhirVersion: "4.0.1", fhirBundle: nil),
					  rid: "abc"))
		let decoded = try JSONDecoder().decode(HealthCardPayload.self, from: JSONEncoder().encode(payload))
		#expect(decoded.vc.rid == "abc")
		#expect(decoded.expiresDate == Date(timeIntervalSince1970: 1_800_000_000))
		#expect(decoded.fhirResources.isEmpty)
	}
}

@Suite struct HealthCardSetTests {

	@Test func readsSpecFile() throws {
		let set = try HealthCardSet(fileData: Fixtures.data("example-00-e-file", "smart-health-card"))
		#expect(set.verifiableCredential.count == 1)
		let jwsList = try set.jwsList()
		#expect(jwsList.first?.compactSerialization == (try Fixtures.exampleJWS()))
	}

	@Test func fileRoundTripWithMultipleCredentials() throws {
		let first = try JWS(compactSerialization: Fixtures.exampleJWS())
		let second = try Fixtures.signCard(Fixtures.examplePayload())
		let set = HealthCardSet(jwsList: [first, second])
		let decoded = try HealthCardSet(fileData: set.fileData())
		#expect(decoded == set)
		#expect(try decoded.jwsList().count == 2)
	}

	@Test func rejectsInvalidFiles() throws {
		#expect(throws: HealthCardError.self) { try HealthCardSet(fileData: Data("{}".utf8)) }
		#expect(throws: HealthCardError.self) { try HealthCardSet(fileData: Data("not json".utf8)) }
		#expect(throws: HealthCardError.self) {
			try HealthCardSet(verifiableCredential: ["bad.jws"]).jwsList()
		}
	}

	@Test func errorDescriptionsAreUserReadable() {
		let errors: [HealthCardError] = [
			.invalidNumericEncoding("x"), .invalidFile("x"), .invalidPayload("x"), .invalidIssuerURL("x"),
			.keyRetrievalFailed("x"), .revocationListUnavailable("x"), .jose(.decryptionFailed),
		]
		for error in errors {
			#expect(error.errorDescription?.isEmpty == false)
		}
	}
}
