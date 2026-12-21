//
//  SHC2HashList.swift
//  SHC2
//
//  Hash-listed card evidence: online signed JSON buckets (spec/auth.md §2.3–2.5) and offline binary
//  snapshots (spec/evidence.md).
//

import CryptoKit
import Foundation
import SMARTHealthCard

// MARK: - Online bucket lookup

/// The signed payload of a hash-list bucket JWS.
public struct SHC2HashBucket: Codable, Hashable, Sendable {
	public static let jwsType = "shc2-hash-bucket+jwt"

	public let iss: String
	public let prefix: String
	public let iat: Int64
	public let hashes: [String]
	public let exp: Double?
	public let revoked: [String]?

	public init(iss: String, prefix: String, iat: Int64, hashes: [String], exp: Double? = nil, revoked: [String]? = nil) {
		self.iss = iss
		self.prefix = prefix
		self.iat = iat
		self.hashes = hashes
		self.exp = exp
		self.revoked = revoked
	}
}

/**
 Online lookup of hash-list buckets at `https://<iss>/.well-known/shc2-hashes/<prefix>.json`.

 The prefix length is local configuration and is never varied in response to a failure, so a lookup reveals at most
 the configured number of digest digits.
 */
public struct SHC2HashListLookup: Sendable {

	public var httpClient: any HTTPClient

	/// Configured prefix digits per issuer: 0 (`all.json`), 2, or 4.
	public var prefixDigits: [String: Int]
	public var defaultPrefixDigits: Int

	public init(httpClient: any HTTPClient = URLSessionHTTPClient(), prefixDigits: [String: Int] = [:],
				defaultPrefixDigits: Int = 0) {
		self.httpClient = httpClient
		self.prefixDigits = prefixDigits
		self.defaultPrefixDigits = defaultPrefixDigits
	}

	func check(issuer: String, digest: Data, verifier: SHC2Verifier, at date: Date) async -> SHC2HashListStatus {
		let digestHex = digest.hexString
		let digits = prefixDigits[issuer] ?? defaultPrefixDigits
		guard [0, 2, 4].contains(digits) else { return .unavailable("Invalid prefix configuration") }
		let prefix = String(digestHex.prefix(digits))
		let fileName = digits == 0 ? "all" : prefix
		guard let url = URL(string: "\(SHC2Issuer.url(issuer))/.well-known/shc2-hashes/\(fileName).json") else {
			return .unavailable("Invalid issuer")
		}

		let data: Data
		do {
			let (body, response) = try await httpClient.send(URLRequest(url: url))
			if response.statusCode == 404 { return .notListed(asOf: nil) }
			guard response.statusCode == 200 else { return .unavailable("HTTP \(response.statusCode)") }
			data = body
		}
		catch {
			return .unavailable(error.localizedDescription)
		}

		// `{ "jws": "<compact>" }` or a bare compact JWS string.
		struct Wrapper: Decodable { let jws: String }
		let compact: String
		if let wrapper = try? JSONDecoder().decode(Wrapper.self, from: data) {
			compact = wrapper.jws
		}
		else if let string = try? JSONDecoder().decode(String.self, from: data) {
			compact = string
		}
		else {
			compact = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
		}

		let keys: JWKSet
		if let pinned = verifier.pinnedKeys, verifier.pinnedKeysIssuer == issuer {
			keys = pinned
		}
		else if let keyProvider = verifier.keyProvider {
			do {
				keys = try await keyProvider.keySet(for: SHC2Issuer.url(issuer))
			}
			catch {
				return .unavailable(error.localizedDescription)
			}
		}
		else {
			return .unavailable("No keys for \(issuer)")
		}

		return Self.evaluate(compactJWS: compact, keys: keys, issuer: issuer, prefix: prefix, digestHex: digestHex,
							 allowedAlgorithms: verifier.allowedBucketAlgorithms, at: date)
	}

	/// Verify a bucket JWS and determine the card's membership (spec/auth.md §2.5 steps 4–7).
	public static func evaluate(compactJWS: String, keys: JWKSet, issuer: String, prefix: String, digestHex: String,
								allowedAlgorithms: Set<SignatureAlgorithm> = [.mlDSA65],
								at date: Date = .now) -> SHC2HashListStatus {
		guard let jws = try? JWS(compactSerialization: compactJWS, maxPayloadBytes: 64 << 20) else {
			return .badListSignature("Malformed bucket JWS")
		}
		guard allowedAlgorithms.contains(jws.header.alg) else {
			return .unsupportedAlgorithm(jws.header.alg.rawValue)
		}
		guard jws.header.typ == SHC2HashBucket.jwsType else {
			return .badListSignature("Wrong typ")
		}

		let eligible = keys.keys.filter { $0.kty == "AKP" && $0.canVerify(jws.header.alg) }
		let candidates: [JWK]
		if let kid = jws.header.kid {
			candidates = eligible.filter { $0.kid == kid }
		}
		else {
			candidates = eligible.count == 1 ? eligible : []
		}
		guard !candidates.isEmpty else { return .badListSignature("No matching key") }
		guard candidates.contains(where: { (try? $0.publicKey()).map(jws.isValidSignature(using:)) == true }) else {
			return .badListSignature("Signature verification failed")
		}

		guard let bucket = try? JSONDecoder().decode(SHC2HashBucket.self, from: jws.payload) else {
			return .badListSignature("Invalid claims")
		}
		let lowerPrefix = prefix.lowercased()
		guard SHC2Issuer.normalize(bucket.iss) == issuer,
			  bucket.prefix.lowercased() == lowerPrefix,
			  digestHex.hasPrefix(lowerPrefix),
			  bucket.iat <= Int64(date.timeIntervalSince1970),
			  (bucket.hashes + (bucket.revoked ?? [])).allSatisfy({ $0.count == 64 && $0.hasPrefix(lowerPrefix) }) else {
			return .badListSignature("Claims do not match")
		}
		if let exp = bucket.exp, date.timeIntervalSince1970 >= exp {
			return .badListSignature("Bucket expired")
		}

		let asOf = Date(timeIntervalSince1970: TimeInterval(bucket.iat))
		if bucket.revoked?.contains(digestHex) == true { return .revoked(asOf: asOf) }
		if bucket.hashes.contains(digestHex) { return .listed(asOf: asOf) }
		return .notListed(asOf: asOf)
	}
}

// MARK: - Offline binary snapshots

/// A verified-format `SHC2FUL1` evidence snapshot (spec/evidence.md).
public struct SHC2EvidenceSnapshot: Hashable, Sendable {

	public static let tag = Data("SHC2FUL1".utf8)
	public static let signatureLength = 3309

	public let issuer: String
	public let issued: Date
	public let expires: Date
	public let active: Set<Data>
	public let revoked: Set<Data>
	/// Every byte before the signature.
	public let body: Data
	public let signature: Data

	/// SHA-256 of the body: the snapshot checkpoint.
	public var checkpoint: Data { Data(SHA256.hash(data: body)) }

	/// The signed message: `"shc2-evidence-v1" || 0x00 || SHA-512(body)`.
	public var signedMessage: Data {
		Self.signedMessage(body: body)
	}

	static func signedMessage(body: Data) -> Data {
		Data("shc2-evidence-v1".utf8) + Data([0x00]) + Data(SHA512.hash(data: body))
	}

	/// Parse snapshot bytes. Does not verify the signature.
	public init(data: Data, maxBytes: Int = 64 << 20) throws(SHC2Error) {
		guard data.count <= maxBytes else { throw .invalidEvidence("Snapshot too large") }
		var reader = ByteReader(data)
		guard reader.read(8) == Self.tag else { throw .invalidEvidence("Unknown tag") }
		guard let issuerLength = reader.readByte(), issuerLength >= 1,
			  let issuerBytes = reader.read(Int(issuerLength)),
			  let issuer = String(data: issuerBytes, encoding: .utf8), SHC2Issuer.isValid(issuer) else {
			throw .invalidEvidence("Invalid issuer")
		}
		let maxTime = (UInt64(1) << 53) - 1
		guard let issued = reader.readUInt(8), let expires = reader.readUInt(8),
			  issued <= maxTime, expires <= maxTime, expires > issued else {
			throw .invalidEvidence("Invalid times")
		}
		guard let activeCount = reader.readUInt(4), let revokedCount = reader.readUInt(4) else {
			throw .invalidEvidence("Truncated counts")
		}
		// Check counts against the exact size before allocating.
		let expectedRemaining = (activeCount + revokedCount) * 32 + UInt64(Self.signatureLength)
		guard UInt64(reader.remainingCount) == expectedRemaining else {
			throw .invalidEvidence("Size does not match counts")
		}
		func readSortedSet(_ count: UInt64) throws(SHC2Error) -> Set<Data> {
			var result = Set<Data>()
			var previous: Data?
			for _ in 0..<count {
				guard let digest = reader.read(32) else { throw .invalidEvidence("Truncated digests") }
				if let previous, !previous.lexicographicallyPrecedes(digest) {
					throw .invalidEvidence("Digests not in strictly increasing order")
				}
				previous = digest
				result.insert(digest)
			}
			return result
		}
		let active = try readSortedSet(activeCount)
		let revoked = try readSortedSet(revokedCount)
		let bodyLength = data.count - Self.signatureLength
		guard let signature = reader.read(Self.signatureLength), reader.remainingCount == 0 else {
			throw .invalidEvidence("Invalid signature length")
		}

		self.issuer = issuer
		self.issued = Date(timeIntervalSince1970: TimeInterval(issued))
		self.expires = Date(timeIntervalSince1970: TimeInterval(expires))
		self.active = active
		self.revoked = revoked
		self.body = Data(data.prefix(bodyLength))
		self.signature = signature
	}

	public func isValidSignature(using key: PublicSigningKey) -> Bool {
		guard key.algorithm == .mlDSA65 else { return false }
		return key.isValidSignature(signature, for: signedMessage)
	}

	/// Build signed snapshot bytes. Intended for tests and issuer tooling.
	public static func sign(issuer: String, issued: Date, expires: Date, active: Set<Data>, revoked: Set<Data>,
							key: PrivateSigningKey) throws(JOSEError) -> Data {
		func uint(_ value: UInt64, _ bytes: Int) -> Data {
			Data((0..<bytes).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) })
		}
		let iss = Data(issuer.utf8)
		var body = tag + Data([UInt8(iss.count)]) + iss
		body += uint(UInt64(issued.timeIntervalSince1970), 8) + uint(UInt64(expires.timeIntervalSince1970), 8)
		body += uint(UInt64(active.count), 4) + uint(UInt64(revoked.count), 4)
		for digest in active.sorted(by: { $0.lexicographicallyPrecedes($1) }) { body += digest }
		for digest in revoked.sorted(by: { $0.lexicographicallyPrecedes($1) }) { body += digest }
		return body + (try key.signature(for: signedMessage(body: body)))
	}
}

/**
 Stores verified evidence snapshots per issuer and answers membership queries offline.

 Each issuer is provisioned with one trusted ML-DSA-65 key and a maximum age. Installation verifies the signature,
 the validity window, and a per-issuer high-water mark that rejects rollbacks (an earlier issuance time, or a
 different body at the same time). Updates are atomic: a failed install leaves the previous state in place.
 */
public actor SHC2EvidenceStore {

	public struct Provision: Sendable {
		public let issuer: String
		public let publicKey: PublicSigningKey
		public let maximumAge: TimeInterval

		public init(issuer: String, publicKey: PublicSigningKey, maximumAge: TimeInterval) {
			self.issuer = SHC2Issuer.normalize(issuer)
			self.publicKey = publicKey
			self.maximumAge = maximumAge
		}
	}

	/// A per-issuer high-water mark, which apps should persist across restarts.
	public struct HighWaterMark: Codable, Hashable, Sendable {
		public let issued: Date
		public let checkpoint: Data
	}

	private var provisions: [String: Provision] = [:]
	private var snapshots: [String: SHC2EvidenceSnapshot] = [:]
	public private(set) var highWaterMarks: [String: HighWaterMark]

	public init(highWaterMarks: [String: HighWaterMark] = [:]) {
		self.highWaterMarks = highWaterMarks
	}

	public func provision(_ provision: Provision) {
		provisions[provision.issuer] = provision
	}

	/// Verify and install a snapshot. Returns the installed snapshot.
	@discardableResult
	public func install(_ data: Data, at date: Date = .now) throws(SHC2Error) -> SHC2EvidenceSnapshot {
		let snapshot = try SHC2EvidenceSnapshot(data: data)
		guard let provision = provisions[snapshot.issuer] else {
			throw .invalidEvidence("Issuer \(snapshot.issuer) is not provisioned")
		}
		guard snapshot.isValidSignature(using: provision.publicKey) else {
			throw .invalidEvidence("Signature verification failed")
		}
		try Self.checkFreshness(snapshot, provision: provision, at: date)
		if let mark = highWaterMarks[snapshot.issuer] {
			if snapshot.issued < mark.issued {
				throw .invalidEvidence("Rollback: snapshot is older than installed evidence")
			}
			if snapshot.issued == mark.issued, snapshot.checkpoint != mark.checkpoint {
				throw .invalidEvidence("Conflicting snapshot with the same issuance time")
			}
		}
		snapshots[snapshot.issuer] = snapshot
		highWaterMarks[snapshot.issuer] = HighWaterMark(issued: snapshot.issued, checkpoint: snapshot.checkpoint)
		return snapshot
	}

	/// Membership of a hash-listed card digest, or `nil` if no evidence is installed for `issuer`.
	public func status(issuer: String, digest: Data, at date: Date = .now) -> SHC2HashListStatus? {
		guard let snapshot = snapshots[issuer], let provision = provisions[issuer] else { return nil }
		do {
			try Self.checkFreshness(snapshot, provision: provision, at: date)
		}
		catch {
			return .unavailable(error.localizedDescription)
		}
		if snapshot.revoked.contains(digest) { return .revoked(asOf: snapshot.issued) }
		if snapshot.active.contains(digest) { return .listed(asOf: snapshot.issued) }
		return .notListed(asOf: snapshot.issued)
	}

	private static func checkFreshness(_ snapshot: SHC2EvidenceSnapshot, provision: Provision,
									   at date: Date) throws(SHC2Error) {
		guard snapshot.issued <= date, date < snapshot.expires else {
			throw .invalidEvidence("Evidence is outside its validity window")
		}
		guard date.timeIntervalSince(snapshot.issued) <= provision.maximumAge else {
			throw .invalidEvidence("Evidence is older than the maximum age")
		}
	}
}

extension Data {
	/// Lowercase hexadecimal.
	var hexString: String {
		map { String(format: "%02x", $0) }.joined()
	}
}
