//
//  SHC2Tests.swift
//  SHC2Tests
//

import CryptoKit
import Foundation
import Testing
@testable import SHC2
import SMARTHealthCard

@Suite struct SHC2FramingTests {

	@Test func uleb128() throws {
		for value: UInt64 in [0, 1, 127, 128, 16_383, 16_384, (1 << 53) - 1] {
			var reader = ByteReader(ByteReader.uleb128(value))
			#expect(try reader.readULEB128() == value)
		}
		#expect(ByteReader.uleb128(128) == Data([0x80, 0x01]))

		func read(_ bytes: [UInt8]) throws -> UInt64 {
			var reader = ByteReader(Data(bytes))
			return try reader.readULEB128()
		}
		#expect(throws: SHC2Error.self) { try read([0x80, 0x00]) }                         // padded
		#expect(throws: SHC2Error.self) { try read([0x80]) }                               // truncated
		#expect(throws: SHC2Error.self) { try read([UInt8](repeating: 0xFF, count: 8) + [0x01]) }  // > 8 bytes
		#expect(throws: SHC2Error.self) { try read([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]) } // > 2^53-1
	}

	@Test func reservedCodecCodepointsAreRefused() throws {
		for codepoint: UInt8 in 120...127 {
			#expect(throws: SHC2Error.self) { try SHC2CardBody(bytes: Data([codepoint, 1, 2])) }
		}
		#expect(throws: SHC2Error.self) { try SHC2CardBody(bytes: Data([0x00]) + Data(count: 31)) }
		let hashAddressed = try SHC2CardBody(bytes: Data([0x00]) + Data(count: 32))
		#expect(hashAddressed.codec == .hashAddressed(sha256: Data(count: 32)))
		let multiByte = try SHC2CardBody(bytes: Data([0x80, 0x01, 0xAA]))
		#expect(multiByte.codec == .registered(128))
	}

	@Test func checkCoversWholeCard() throws {
		let bytes = SHC2Card.encode(body: try CardFactory.rawBody(), authentication: .unsigned)
		#expect(try SHC2Card(bytes: bytes).bytes == bytes)
		var corrupted = bytes
		corrupted[3] ^= 1
		#expect(throws: SHC2Error.malformedCard("card check failed")) { try SHC2Card(bytes: corrupted) }
	}

	@Test func wrapperRoundTrips() throws {
		let body = try CardFactory.rawBody()
		let salt = Data(repeating: 7, count: 16)
		let hashListed = try SHC2Card(bytes: SHC2Card.encode(body: body, authentication: .hashListed(issuer: "a.example", salt: salt)))
		#expect(hashListed.authentication == .hashListed(issuer: "a.example", salt: salt))
		#expect(hashListed.body == body)
		#expect(hashListed.hashListDigest == SHC2Card.hashListDigest(salt: salt, body: body))

		let signed = SHC2Authentication.signed(algorithmID: 9, keyReference: .keyHint(Data(count: 8)),
											   binding: .card(sha256: Data(count: 32)), signature: Data(count: 300))
		let card = try SHC2Card(bytes: SHC2Card.encode(body: body, authentication: signed))
		#expect(card.authentication == signed)
		#expect(card.issuer == nil)
	}

	@Test func truncatedWrappersAreRefused() throws {
		let body = try CardFactory.rawBody()
		let full = SHC2Card.encode(body: body, authentication: .hashListed(issuer: "a.example", salt: Data(count: 16)))
		// Re-check every truncation of the outer body (minus the original check) with a fresh check.
		for length in 3..<(full.count - 2 - body.bytes.count) {
			let outer = full.prefix(length)
			let bytes = outer + Data(SHA256.hash(data: outer).prefix(2))
			#expect(throws: SHC2Error.self, "length \(length)") { try SHC2Card(bytes: bytes) }
		}
	}

	@Test(arguments: [
		("issuer.example.org", true),
		("issuer.example.org:8443/path/x", true),
		("https://issuer.example.org", false),
		("issuer.example.org/", false),
		("/issuer", false),
		("user@issuer.example.org", false),
		("issuer.example.org?q", false),
		("issuer.example.org/../x", false),
		("issuer.example.org//x", false),
		("issuer example.org", false),
		("", false),
	])
	func issuerSyntax(_ issuer: String, _ valid: Bool) {
		#expect(SHC2Issuer.isValid(issuer) == valid)
	}

	@Test func issuerNormalization() {
		#expect(SHC2Issuer.normalize("HTTPS://issuer.example.org//") == "issuer.example.org")
		#expect(SHC2Issuer.url("issuer.example.org") == "https://issuer.example.org")
	}

	@Test func transportRoundTripForAllTailLengths() throws {
		for length in 1...30 {
			let bytes = Data((0..<length).map { UInt8(truncatingIfNeeded: 255 - $0) })
			let qr = SHC2Transport.qrText(for: bytes)
			#expect(try SHC2Transport.cardBytes(from: qr) == bytes)
			let link = SHC2Transport.linkText(for: bytes, viewerPrefix: "https://viewer.example/")
			#expect(try SHC2Transport.cardBytes(from: link) == bytes)
		}
		#expect(throws: SHC2Error.self) { try SHC2Transport.cardBytes(from: "https://example.org") }
	}
}

@Suite struct SHC2SignedCardTests {

	@Test(arguments: [SignatureAlgorithm.mlDSA65, .es384])
	func signAndVerify(_ algorithm: SignatureAlgorithm) async throws {
		let (card, keys, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: algorithm)
		let result = await CardFactory.verifier(keys: keys).verify(card)
		#expect(result.auth == .signatureValid(algorithm: algorithm, keyID: keys.keys[0].kid))
		#expect(result.isIssuerTrusted)
		#expect(result.contents?.shlink?.url == "https://shl.example.org/m")

		// Also via link text.
		let viaText = try await CardFactory.verifier(keys: keys).verify(text: SHC2Transport.linkText(for: card.bytes))
		#expect(viaText.auth.isAuthenticated)
	}

	@Test func keyHintReference() async throws {
		let (card, keys, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: .mlDSA65, useKeyHint: true)
		// Key hints are matched only against locally supplied keys, for any issuer.
		let verifier = SHC2Verifier(keyProvider: nil, pinnedKeys: keys)
		#expect(await verifier.verify(card).auth.isAuthenticated)
		#expect(await SHC2Verifier(keyProvider: nil).verify(card).auth == .keyNotFound)
	}

	@Test func keyTypeMustMatchAlgorithm() async throws {
		let (card, _, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: .es384)
		// Same kid, but an ML-DSA key: not an eligible candidate for alg_id 4.
		let (_, otherKeys, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: .mlDSA65)
		guard case .signed(_, .issuerKeyID(_, let prefix), _, _) = card.authentication else { return }
		var wrongType = otherKeys.keys[0]
		wrongType.kid = nil
		let verifier = CardFactory.verifier(keys: JWKSet(keys: [wrongType]))
		#expect(SHC2Verifier.kidPrefix(try wrongType.thumbprint()) != prefix)
		#expect(await verifier.verify(card).auth == .keyNotFound)
	}

	@Test func wrongKeyWithMatchingPrefixFails() async throws {
		let (card, keys, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: .es384)
		var impostor = JWK(try PrivateSigningKey.generate(.es384).publicKey)
		impostor.kid = keys.keys[0].kid
		#expect(await CardFactory.verifier(keys: JWKSet(keys: [impostor])).verify(card).auth == .badSignature)
		// With the real key among the candidates, verification succeeds.
		#expect(await CardFactory.verifier(keys: JWKSet(keys: [impostor] + keys.keys)).verify(card).auth.isAuthenticated)
	}

	@Test func reservedAndDisallowedAlgorithms() async throws {
		let body = try CardFactory.rawBody()
		for algorithmID: UInt8 in [0, 2, 3, 5, 255] {
			let bytes = SHC2Card.encode(body: body, authentication: .signed(
				algorithmID: algorithmID, keyReference: .keyHint(Data(count: 8)), binding: .none, signature: Data(count: 64)))
			let card = try SHC2Card(bytes: bytes)  // parses cleanly
			let result = await SHC2Verifier(keyProvider: nil).verify(card)
			#expect(result.auth == .unsupportedAlgorithm(algorithmID))
			#expect(result.contents != nil)  // a caution, not a forgery
		}

		var verifier = SHC2Verifier(keyProvider: nil)
		verifier.allowedAlgorithms = [SHC2Algorithm.mlDSA65]
		let (es384Card, _, _) = try CardFactory.signed(body, algorithm: .es384)
		#expect(await verifier.verify(es384Card).auth == .unsupportedAlgorithm(SHC2Algorithm.es384))
	}

	@Test func es384SignatureMustBe96Bytes() async throws {
		let bytes = SHC2Card.encode(body: try CardFactory.rawBody(), authentication: .signed(
			algorithmID: SHC2Algorithm.es384, keyReference: .keyHint(Data(count: 8)), binding: .none, signature: Data(count: 95)))
		#expect(await SHC2Verifier(keyProvider: nil).verify(try SHC2Card(bytes: bytes)).auth == .badSignature)
	}

	@Test func keyRetrievalFailure() async throws {
		let (card, _, _) = try CardFactory.signed(try CardFactory.rawBody(), algorithm: .mlDSA65)
		let verifier = SHC2Verifier(keyProvider: RemoteKeyProvider(httpClient: MockHTTP()))
		guard case .keyUnavailable = await verifier.verify(card).auth else {
			Issue.record("Expected keyUnavailable")
			return
		}
	}

	@Test func boundLinkedRecords() async throws {
		let scanned = try CardFactory.unsigned(try CardFactory.rawBody())
		let recordBody = try CardFactory.rawBody(#"{"bundle":{"resourceType":"Bundle","type":"collection","entry":[]}}"#)
		let (bound, keys, key) = try CardFactory.signed(recordBody, algorithm: .mlDSA65, binding: .card(sha256: scanned.body.sha256))
		let verifier = CardFactory.verifier(keys: keys)

		let result = try await verifier.verifyLinkedRecord(bound.bytes, scannedCard: scanned)
		#expect(result.binding == .boundToCard)
		#expect(result.contents?.bundle?.entry?.isEmpty == true)

		// A valid signature without binding: "Signed by <iss>, but not issued for this card".
		let unboundBytes = try SHC2Verifier.sign(body: recordBody, key: key,
												 keyReference: .issuerKeyID(issuer: CardFactory.issuer,
																			kidPrefix: SHC2Verifier.kidPrefix(keys.keys[0].kid!)))
		#expect(try await verifier.verifyLinkedRecord(unboundBytes, scannedCard: scanned).binding == .signedButNotForThisCard)

		// Unsigned linked records are never "bound".
		let unsigned = SHC2Card.encode(body: recordBody, authentication: .unsigned)
		let unsignedResult = try await verifier.verifyLinkedRecord(unsigned, scannedCard: scanned)
		#expect(unsignedResult.auth == .unsigned)
		#expect(unsignedResult.binding == .notVerified)
	}

	@Test func verifiesLinkedRecordsFromResolvedLink() async throws {
		let scanned = try CardFactory.unsigned(try CardFactory.rawBody())
		let (bound, keys, _) = try CardFactory.signed(try CardFactory.rawBody("{}"), algorithm: .mlDSA65,
													  binding: .card(sha256: scanned.body.sha256))
		let shlKey = Data(repeating: 5, count: 32)
		let manifest = HealthLinkManifest(files: [
			.init(contentType: "application/shc2", embedded: try JWE.encrypt(bound.bytes, key: shlKey).compactSerialization),
			.init(contentType: "application/fhir+json",
				  embedded: try JWE.encrypt(Data(#"{"resourceType":"Bundle","type":"collection"}"#.utf8), key: shlKey).compactSerialization),
		])
		let http = MockHTTP(["https://shl.example.org/m": (200, try JSONEncoder().encode(manifest))])
		let link = HealthLink(payload: HealthLinkPayload(url: "https://shl.example.org/m", key: shlKey))
		let resolution = try await HealthLinkResolver(httpClient: http).resolve(link, recipient: "Reader")

		let results = await CardFactory.verifier(keys: keys).verifyLinkedRecords(in: resolution, scannedCard: scanned)
		#expect(results.count == 1)  // the FHIR fallback is not an shc2 record
		#expect(try results[0].get().binding == .boundToCard)
	}

	@Test func malformedContentsAreReported() async throws {
		let card = try CardFactory.unsigned(try CardFactory.rawBody("not json"))
		let result = await SHC2Verifier(keyProvider: nil).verify(card)
		#expect(result.contents == nil)
		#expect(result.contentsError?.contains("Unable to decode") == true)
	}
}

@Suite struct SHC2HashListTests {

	let issuer = "issuer.example.org"

	func bucket(_ claims: SHC2HashBucket, key: PrivateSigningKey, kid: String?, typ: String? = SHC2HashBucket.jwsType) throws -> String {
		let payload = try JSONEncoder().encode(claims)
		return try JWS.sign(payload: payload, header: JWSHeader(alg: key.algorithm, kid: kid, typ: typ), key: key).compactSerialization
	}

	func hashListedCard() throws -> SHC2Card {
		try SHC2Card(bytes: SHC2Card.encode(body: CardFactory.rawBody(),
											 authentication: .hashListed(issuer: issuer, salt: Data(repeating: 3, count: 16))))
	}

	@Test func bucketEvaluation() throws {
		let key = try PrivateSigningKey.generate(.mlDSA65)
		let jwk = JWK(key.publicKey)
		let keys = JWKSet(keys: [jwk])
		let digest = try #require(try hashListedCard().hashListDigest).hexString
		let now = Date(timeIntervalSince1970: 1_800_000_000)
		let iat = Int64(now.timeIntervalSince1970) - 60
		let other = String(repeating: "0", count: 64)

		func evaluate(_ claims: SHC2HashBucket, prefix: String = "", kid: String? = jwk.kid,
					  typ: String? = SHC2HashBucket.jwsType, signer: PrivateSigningKey? = nil) throws -> SHC2HashListStatus {
			SHC2HashListLookup.evaluate(compactJWS: try bucket(claims, key: signer ?? key, kid: kid, typ: typ), keys: keys,
										issuer: issuer, prefix: prefix, digestHex: digest, at: now)
		}
		let asOf = Date(timeIntervalSince1970: TimeInterval(iat))

		#expect(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest])) == .listed(asOf: asOf))
		#expect(try evaluate(.init(iss: "https://\(issuer)/", prefix: "", iat: iat, hashes: [digest])) == .listed(asOf: asOf))
		#expect(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [other])) == .notListed(asOf: asOf))
		// Revocation wins even if also listed.
		#expect(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest], revoked: [digest])) == .revoked(asOf: asOf))
		// kid may be omitted when exactly one eligible key exists.
		#expect(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), kid: nil) == .listed(asOf: asOf))
		// Two-digit prefix bucket.
		let prefix = String(digest.prefix(2))
		#expect(try evaluate(.init(iss: issuer, prefix: prefix.uppercased(), iat: iat, hashes: [digest]), prefix: prefix) == .listed(asOf: asOf))

		// Failures.
		func isBad(_ status: SHC2HashListStatus) -> Bool {
			if case .badListSignature = status { return true }
			return false
		}
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), typ: "JWT")))
		#expect(isBad(try evaluate(.init(iss: "other.example", prefix: "", iat: iat, hashes: [digest]))))
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "ab", iat: iat, hashes: [digest]))))
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat + 3600, hashes: [digest]))))
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest], exp: now.timeIntervalSince1970))))
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: ["short"]))))
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), kid: "unknown")))
		let impostor = try PrivateSigningKey.generate(.mlDSA65)
		#expect(isBad(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), signer: impostor)))
		#expect(isBad(SHC2HashListLookup.evaluate(compactJWS: "garbage", keys: keys, issuer: issuer, prefix: "", digestHex: digest)))

		// Classical algorithms are never accepted for buckets.
		let classical = try PrivateSigningKey.generate(.es384)
		#expect(try evaluate(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), signer: classical)
				== .unsupportedAlgorithm("ES384"))
	}

	@Test func onlineLookup() async throws {
		let key = try PrivateSigningKey.generate(.mlDSA65)
		let jwk = JWK(key.publicKey)
		let card = try hashListedCard()
		let digest = try #require(card.hashListDigest).hexString
		let iat = Int64(Date.now.timeIntervalSince1970) - 60
		let jws = try bucket(.init(iss: issuer, prefix: "", iat: iat, hashes: [digest]), key: key, kid: jwk.kid)

		let http = MockHTTP([
			"https://\(issuer)/.well-known/shc2-hashes/all.json": (200, try JSONEncoder().encode(["jws": jws])),
			"https://\(issuer)/.well-known/jwks.json": (200, try JSONEncoder().encode(JWKSet(keys: [jwk]))),
			"https://\(issuer)/.well-known/shc2-hashes/\(digest.prefix(4)).json": (404, Data()),
		])
		var verifier = SHC2Verifier(keyProvider: RemoteKeyProvider(httpClient: http), trustedIssuers: [issuer])
		verifier.hashListLookup = SHC2HashListLookup(httpClient: http)
		let result = await verifier.verify(card)
		guard case .hashList(.listed) = result.auth else {
			Issue.record("Expected listed, got \(result.auth)")
			return
		}
		#expect(result.isIssuerTrusted)

		// A configured 4-digit prefix requests only that bucket; a 404 means "not listed".
		verifier.hashListLookup = SHC2HashListLookup(httpClient: http, prefixDigits: [issuer: 4])
		#expect(await verifier.verify(card).auth == .hashList(.notListed(asOf: nil)))
		let requested = await http.requestedURLs
		#expect(requested.contains("https://\(issuer)/.well-known/shc2-hashes/\(digest.prefix(4)).json"))
		#expect(!requested.contains { $0.contains("shc2-hashes/\(digest.prefix(2)).json") })
	}

	@Test func onlineLookupIsOffByDefault() async throws {
		let http = MockHTTP()
		let verifier = SHC2Verifier(keyProvider: RemoteKeyProvider(httpClient: http))
		guard case .hashList(.unavailable) = await verifier.verify(try hashListedCard()).auth else {
			Issue.record("Expected unavailable")
			return
		}
		#expect(await http.requestedURLs.isEmpty)
	}
}

@Suite struct SHC2EvidenceTests {

	let issuer = "issuer.example.org"
	let t0 = Date(timeIntervalSince1970: 1_800_000_000)

	func digest(_ n: UInt8) -> Data { Data(SHA256.hash(data: Data([n]))) }

	@Test func snapshotRoundTripAndOfflineMembership() async throws {
		let key = try PrivateSigningKey.generate(.mlDSA65)
		let card = try SHC2Card(bytes: SHC2Card.encode(body: CardFactory.rawBody(),
														authentication: .hashListed(issuer: issuer, salt: Data(count: 16))))
		let cardDigest = try #require(card.hashListDigest)
		let data = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0 + 86_400,
												 active: [cardDigest, digest(1), digest(2)], revoked: [digest(3)], key: key)
		let snapshot = try SHC2EvidenceSnapshot(data: data)
		#expect(snapshot.issuer == issuer)
		#expect(snapshot.active.count == 3)
		#expect(snapshot.isValidSignature(using: key.publicKey))
		#expect(snapshot.signedMessage.count == 81)

		let store = SHC2EvidenceStore()
		await store.provision(.init(issuer: "https://\(issuer)/", publicKey: key.publicKey, maximumAge: 3600))
		try await store.install(data, at: t0 + 60)

		var verifier = SHC2Verifier(keyProvider: nil)
		verifier.evidenceStore = store
		#expect(await verifier.verify(card, at: t0 + 120).auth == .hashList(.listed(asOf: t0)))
		#expect(await store.status(issuer: issuer, digest: digest(3), at: t0 + 120) == .revoked(asOf: t0))
		#expect(await store.status(issuer: issuer, digest: digest(9), at: t0 + 120) == .notListed(asOf: t0))
		#expect(await store.status(issuer: "other.example", digest: digest(1), at: t0 + 120) == nil)

		// Stale evidence can't establish current validity.
		guard case .unavailable = await store.status(issuer: issuer, digest: cardDigest, at: t0 + 7200) else {
			Issue.record("Expected stale evidence to be unavailable")
			return
		}
		#expect(await store.highWaterMarks[issuer]?.issued == t0)
	}

	@Test func installRejectsBadEvidence() async throws {
		let key = try PrivateSigningKey.generate(.mlDSA65)
		let store = SHC2EvidenceStore()
		let first = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0 + 86_400, active: [digest(1)], revoked: [], key: key)

		// Not provisioned.
		await #expect(throws: SHC2Error.self) { try await store.install(first, at: t0) }
		await store.provision(.init(issuer: issuer, publicKey: key.publicKey, maximumAge: 86_400))

		// Wrong signing key.
		let forged = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0 + 86_400, active: [digest(1)],
												   revoked: [], key: PrivateSigningKey.generate(.mlDSA65))
		await #expect(throws: SHC2Error.invalidEvidence("Signature verification failed")) { try await store.install(forged, at: t0) }

		// Outside the validity window.
		await #expect(throws: SHC2Error.self) { try await store.install(first, at: t0 - 1) }
		await #expect(throws: SHC2Error.self) { try await store.install(first, at: t0 + 86_400) }

		try await store.install(first, at: t0)
		try await store.install(first, at: t0 + 1)  // same body again is fine

		// Rollback and conflicting snapshots are rejected; the installed state is unchanged.
		let older = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0 - 10, expires: t0 + 86_400, active: [], revoked: [], key: key)
		await #expect(throws: SHC2Error.self) { try await store.install(older, at: t0 + 2) }
		let conflicting = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0 + 86_400, active: [digest(2)], revoked: [], key: key)
		await #expect(throws: SHC2Error.self) { try await store.install(conflicting, at: t0 + 2) }
		#expect(await store.status(issuer: issuer, digest: digest(1), at: t0 + 3) == .listed(asOf: t0))

		// A newer snapshot replaces it.
		let newer = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0 + 100, expires: t0 + 86_400, active: [], revoked: [digest(1)], key: key)
		try await store.install(newer, at: t0 + 200)
		#expect(await store.status(issuer: issuer, digest: digest(1), at: t0 + 201) == .revoked(asOf: t0 + 100))

		// High-water marks persist across a new store instance.
		let restarted = SHC2EvidenceStore(highWaterMarks: await store.highWaterMarks)
		await restarted.provision(.init(issuer: issuer, publicKey: key.publicKey, maximumAge: 86_400))
		await #expect(throws: SHC2Error.self) { try await restarted.install(first, at: t0 + 300) }
	}

	@Test func malformedSnapshotsAreRejected() throws {
		let key = try PrivateSigningKey.generate(.mlDSA65)
		let valid = try SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0 + 10, active: [digest(1), digest(2)],
												  revoked: [], key: key)
		#expect(throws: SHC2Error.self) { try SHC2EvidenceSnapshot(data: valid.dropLast()) }        // truncated
		#expect(throws: SHC2Error.self) { try SHC2EvidenceSnapshot(data: valid + Data([0])) }       // surplus
		#expect(throws: SHC2Error.self) { try SHC2EvidenceSnapshot(data: Data("SHC2DIF1".utf8) + valid.dropFirst(8)) }
		#expect(throws: SHC2Error.self) { try SHC2EvidenceSnapshot(data: valid, maxBytes: 100) }

		// Swap the two digests so they are out of order.
		let headerLength = 8 + 1 + issuer.utf8.count + 16 + 8
		var unordered = valid
		let a = valid.subdata(in: headerLength..<(headerLength + 32))
		let b = valid.subdata(in: (headerLength + 32)..<(headerLength + 64))
		unordered.replaceSubrange(headerLength..<(headerLength + 64), with: b + a)
		#expect(throws: SHC2Error.invalidEvidence("Digests not in strictly increasing order")) {
			try SHC2EvidenceSnapshot(data: unordered)
		}

		// expires must be after issued.
		#expect(throws: SHC2Error.self) {
			try SHC2EvidenceSnapshot(data: SHC2EvidenceSnapshot.sign(issuer: issuer, issued: t0, expires: t0, active: [], revoked: [], key: key))
		}
	}
}
