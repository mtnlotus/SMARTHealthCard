//
//  SHC2VectorTests.swift
//  SHC2Tests
//
//  Interoperability tests against the official shc2-poc vectors.
//

import Foundation
import Testing
@testable import SHC2
import SMARTHealthCard

/// Expect `body` to throw an ``SHC2Error`` whose description contains the vector's expected error text.
func expectRefusal<T>(_ name: String, containing expected: String, _ body: () throws -> T,
					  sourceLocation: SourceLocation = #_sourceLocation) {
	do {
		_ = try body()
		Issue.record("\(name): expected refusal '\(expected)'", sourceLocation: sourceLocation)
	}
	catch let error as SHC2Error {
		#expect(error.errorDescription?.contains(expected) == true, "\(name): \(error)", sourceLocation: sourceLocation)
	}
	catch {
		Issue.record("\(name): unexpected error \(error)", sourceLocation: sourceLocation)
	}
}

@Suite struct SHC2TransportVectorTests {

	@Test func decodesAllTransportVectors() throws {
		for vector in try Vectors.load("transport") {
			let name = vector["name"] as? String ?? "?"
			guard let text = (vector["qrText"] ?? vector["linkText"]) as? String else { continue }

			if let expectedError = vector["expectedError"] as? String {
				expectRefusal(name, containing: expectedError) { try SHC2Transport.cardBytes(from: text) }
				continue
			}

			let bytes = try SHC2Transport.cardBytes(from: text)
			#expect(bytes.hex == vector["cardHex"] as? String, "\(name)")
			let card = try SHC2Card(bytes: bytes)
			#expect(card.body.bytes.hex == vector["expectedInnerBodyHex"] as? String, "\(name)")
		}
	}

	@Test func reEncodesTransportVectors() throws {
		for vector in try Vectors.load("transport") where vector["expectedError"] == nil {
			let bytes = Data(hex: try #require(vector["cardHex"] as? String))
			if let qrText = vector["qrText"] as? String {
				let prefix = qrText.components(separatedBy: "#").count == 2 ? qrText.components(separatedBy: "#")[0] : nil
				#expect(SHC2Transport.qrText(for: bytes, viewerPrefix: prefix) == qrText)
			}
			if let linkText = vector["linkText"] as? String {
				#expect(SHC2Transport.linkText(for: bytes) == linkText)
			}
		}
	}
}

@Suite struct SHC2CardVectorTests {

	@Test func parsesOrRefusesAllCardVectors() throws {
		for vector in try Vectors.load("card") + Vectors.load("auth") {
			let name = vector["name"] as? String ?? "?"
			let bytes = Data(hex: try #require(vector["cardHex"] as? String))

			if let expectedError = vector["expectedError"] as? String, vector["decode"] == nil {
				expectRefusal(name, containing: expectedError) { try SHC2Card(bytes: bytes) }
				continue
			}

			// Codec-level failures (decode: true) still have valid framing.
			let card = try SHC2Card(bytes: bytes)
			if let inner = vector["expectedInnerBodyHex"] as? String {
				#expect(card.body.bytes.hex == inner, "\(name)")
			}
			switch (vector["expectedAuthKind"] as? String, card.authentication) {
			case ("none", .unsigned), ("hash-bucket", .hashListed), ("inline-sig", .signed), (nil, _):
				break
			default:
				Issue.record("\(name): unexpected auth \(card.authentication)")
			}
		}
	}

	@Test func rawCodecLinkOnlyCard() async throws {
		let vector = try Vectors.named("unsigned-registered-raw-link-only", in: "card")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		#expect(card.body.codec == .raw)

		let result = await SHC2Verifier(keyProvider: nil).verify(card)
		#expect(result.auth == .unsigned)
		let shlink = try #require(result.contents?.shlink)
		let expected = try #require(vector["expectedShlink"] as? [String: Any])
		#expect(shlink.url == expected["url"] as? String)
		#expect(shlink.key == expected["key"] as? String)
		#expect(shlink.exp == (expected["exp"] as? NSNumber)?.int64Value)
		#expect(shlink.flags == [.longTerm])
		#expect(shlink.label == expected["label"] as? String)
		#expect(result.contents?.healthLink?.payload == shlink)
	}

	@Test func fhirAndHashAddressedCodecsAreNotDecoded() async throws {
		for name in ["unsigned-base-patient-observation", "unsigned-hash-addressed-opaque"] {
			let vector = try Vectors.named(name, in: "card")
			let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
			let result = await SHC2Verifier(keyProvider: nil).verify(card)
			#expect(result.contents == nil)
			#expect(result.contentsError?.contains("Unsupported codec") == true)
		}
	}
}

@Suite struct SHC2AuthVectorTests {

	@Test func hashListedDigest() throws {
		let vector = try Vectors.named("hash-listed-shlink-only", in: "auth")
		let card = try SHC2Card(text: try #require(vector["qrText"] as? String))
		#expect(card.bytes.hex == vector["cardHex"] as? String)
		#expect(card.issuer == "issuer.example.org")
		#expect(card.hashListDigest?.hex == vector["expectedDigestHex"] as? String)
	}

	@Test func hashListedWithoutEvidenceIsUnresolved() async throws {
		let vector = try Vectors.named("hash-listed-shlink-only", in: "auth")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		let result = await SHC2Verifier(keyProvider: nil).verify(card)
		guard case .hashList(.unavailable) = result.auth else {
			Issue.record("Expected unavailable, got \(result.auth)")
			return
		}
		#expect(!result.auth.isAuthenticated)
	}

	@Test(arguments: ["signed-es384-inline-qr", "signed-es384-key-hint-hash-addressed", "signed-ml-dsa-65-bound-iss-kid"])
	func verifiesSignedVectors(_ name: String) async throws {
		let vector = try Vectors.named(name, in: "auth")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		#expect(card.signingInput?.hex == vector["expectedSigningInputHex"] as? String)

		guard case .signed(let algorithmID, _, _, _) = card.authentication else {
			Issue.record("Expected signed card")
			return
		}
		#expect(Int(algorithmID) == vector["expectedAlgId"] as? Int)

		let verifier = CardFactory.verifier(keys: try Vectors.jwks(vector))
		let result = await verifier.verify(card)
		guard case .signatureValid(let algorithm, _) = result.auth else {
			Issue.record("\(name): expected valid signature, got \(result.auth)")
			return
		}
		#expect(algorithm == SHC2Algorithm.signatureAlgorithm(algorithmID))
		#expect(result.auth.isAuthenticated)
	}

	@Test func transportFormsOfSignedVectors() throws {
		let qr = try Vectors.named("signed-es384-inline-qr", in: "auth")
		#expect(try SHC2Card(text: try #require(qr["qrText"] as? String)).bytes.hex == qr["cardHex"] as? String)
		let link = try Vectors.named("signed-es384-key-hint-hash-addressed", in: "auth")
		#expect(try SHC2Card(text: try #require(link["linkText"] as? String)).bytes.hex == link["cardHex"] as? String)
	}

	@Test func boundMLDSALinkedRecord() async throws {
		let vector = try Vectors.named("signed-ml-dsa-65-bound-iss-kid", in: "auth")
		let recordBytes = Data(hex: try #require(vector["cardHex"] as? String))
		let preview = try SHC2CardBody(bytes: Data(hex: try #require(vector["previewInnerBodyHex"] as? String)))
		let scanned = try CardFactory.unsigned(preview)
		let verifier = CardFactory.verifier(keys: try Vectors.jwks(vector))

		let result = try await verifier.verifyLinkedRecord(recordBytes, scannedCard: scanned)
		#expect(result.binding == .boundToCard)
		#expect(result.isIssuerTrusted)

		// The same record presented with a different scanned card is "not issued for this card".
		let other = try CardFactory.unsigned(try CardFactory.rawBody())
		let mismatch = try await verifier.verifyLinkedRecord(recordBytes, scannedCard: other)
		#expect(mismatch.binding == .signedButNotForThisCard)
	}

	@Test func es384IsNotAcceptedForLinkedRecords() async throws {
		let vector = try Vectors.named("signed-es384-inline-qr", in: "auth")
		let bytes = Data(hex: try #require(vector["cardHex"] as? String))
		let scanned = try CardFactory.unsigned(try SHC2Card(bytes: bytes).body)
		let result = try await CardFactory.verifier(keys: try Vectors.jwks(vector)).verifyLinkedRecord(bytes, scannedCard: scanned)
		#expect(result.auth == .unsupportedAlgorithm(SHC2Algorithm.es384))
		#expect(result.binding == .notVerified)
	}

	@Test func tamperedSignatureIsRejected() async throws {
		let vector = try Vectors.named("signed-es384-inline-qr", in: "auth")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		guard case .signed(let alg, let ref, let bind, var signature) = card.authentication else { return }
		signature[10] ^= 0x01
		let tampered = try SHC2Card(bytes: SHC2Card.encode(body: card.body,
															authentication: .signed(algorithmID: alg, keyReference: ref,
																					binding: bind, signature: signature)))
		let result = await CardFactory.verifier(keys: try Vectors.jwks(vector)).verify(tampered)
		#expect(result.auth == .badSignature)
		#expect(result.contents == nil)
		#expect(result.contentsError?.contains("Authentication failed") == true)
	}

	@Test func pinnedKeysForAnotherIssuerAreNotUsed() async throws {
		let vector = try Vectors.named("signed-es384-inline-qr", in: "auth")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		let verifier = SHC2Verifier(keyProvider: nil, pinnedKeys: try Vectors.jwks(vector), pinnedKeysIssuer: "other.example.org")
		#expect(await verifier.verify(card).auth == .keyNotFound)
	}

	@Test func fetchesIssuerKeysOverHTTPS() async throws {
		let vector = try Vectors.named("signed-es384-inline-qr", in: "auth")
		let card = try SHC2Card(bytes: Data(hex: try #require(vector["cardHex"] as? String)))
		let jwks = try JSONSerialization.data(withJSONObject: vector["jwks"] as Any)
		let http = MockHTTP(["https://issuer.example.org/.well-known/jwks.json": (200, jwks)])
		let verifier = SHC2Verifier(keyProvider: RemoteKeyProvider(httpClient: http))
		let result = await verifier.verify(card)
		guard case .signatureValid = result.auth else {
			Issue.record("Expected valid, got \(result.auth)")
			return
		}
		#expect(!result.isIssuerTrusted)  // valid signature, but not in the trusted set
	}
}
