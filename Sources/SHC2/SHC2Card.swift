//
//  SHC2Card.swift
//  SHC2
//
//  Binary card framing (spec/card.md) and authentication wrappers (spec/auth.md).
//

import CryptoKit
import Foundation

/// The codec named by a card body.
public enum SHC2CodecReference: Hashable, Sendable {
	/// A registered codec ID (`1` = built-in `raw`, `2` = `fhir`).
	case registered(UInt64)
	/// A codec identified by the SHA-256 of its WebAssembly module.
	case hashAddressed(sha256: Data)

	public static let raw = SHC2CodecReference.registered(1)
	public static let fhir = SHC2CodecReference.registered(2)
}

/// `codec_ref || codec_input`: the part of a card that is signed, hashed, and bound.
public struct SHC2CardBody: Hashable, Sendable {
	/// The exact body bytes.
	public let bytes: Data
	public let codec: SHC2CodecReference
	/// Bytes passed untouched to the codec.
	public let codecInput: Data

	/// SHA-256 of the body, as used by linked-record binding.
	public var sha256: Data { Data(SHA256.hash(data: bytes)) }

	public init(bytes: Data) throws(SHC2Error) {
		guard !bytes.isEmpty else { throw .malformedCard("empty card body") }
		var reader = ByteReader(bytes)
		let codecID = try reader.readULEB128()
		switch codecID {
		case 0:
			guard let digest = reader.read(32) else { throw .malformedCard("truncated hash-addressed codec reference") }
			codec = .hashAddressed(sha256: digest)
		case 120...127:
			throw .malformedCard("reserved hash-addressed codec codepoint \(codecID)")
		default:
			codec = .registered(codecID)
		}
		self.bytes = Data(bytes)
		self.codecInput = reader.remaining
	}
}

/// How a signed card names its verification key.
public enum SHC2KeyReference: Hashable, Sendable {
	/// `0x00`: issuer plus `SHA-256(UTF-8(kid))[0..8]`.
	case issuerKeyID(issuer: String, kidPrefix: Data)
	/// `0x01`: `SHA-256(raw public key)[0..8]`, matched against locally supplied keys.
	case keyHint(Data)

	/// The exact wire bytes, as included in the signature input.
	public var bytes: Data {
		switch self {
		case .issuerKeyID(let issuer, let kidPrefix):
			let iss = Data(issuer.utf8)
			return Data([0x00, UInt8(iss.count)]) + iss + kidPrefix
		case .keyHint(let hint):
			return Data([0x01]) + hint
		}
	}

	public var issuer: String? {
		if case .issuerKeyID(let issuer, _) = self { return issuer }
		return nil
	}
}

/// What a signed card's signature commits to beyond its own body.
public enum SHC2Binding: Hashable, Sendable {
	/// `0x00`: a standalone card.
	case none
	/// `0x01`: a linked record bound to the scanned card body with this SHA-256.
	case card(sha256: Data)

	public var bytes: Data {
		switch self {
		case .none: return Data([0x00])
		case .card(let digest): return Data([0x01]) + digest
		}
	}
}

/// The card's authentication wrapper.
public enum SHC2Authentication: Hashable, Sendable {
	case unsigned
	/// `0x80 0x00 0x01`
	case hashListed(issuer: String, salt: Data)
	/// `0x80 0x00 0x02`
	case signed(algorithmID: UInt8, keyReference: SHC2KeyReference, binding: SHC2Binding, signature: Data)
}

/**
 A parsed SHC2 card.

 Parsing verifies the 2-byte integrity check and the full framing, refusing reserved tags and non-canonical encodings,
 but does not verify signatures or list membership; use ``SHC2Verifier``.
 */
public struct SHC2Card: Hashable, Sendable {

	/// The complete card bytes, including wrapper and check.
	public let bytes: Data
	public let authentication: SHC2Authentication
	public let body: SHC2CardBody

	/// Parse QR text (`shc2:/<digits>`) or link text (`shc2:/b/...`), with or without a viewer URL prefix.
	public init(text: some StringProtocol) throws(SHC2Error) {
		try self.init(bytes: try SHC2Transport.cardBytes(from: text))
	}

	public init(bytes input: Data) throws(SHC2Error) {
		let bytes = Data(input)
		guard bytes.count >= 3 else { throw .malformedCard("too short") }
		let outer = bytes.prefix(bytes.count - 2)
		guard Data(SHA256.hash(data: outer).prefix(2)) == bytes.suffix(2) else {
			throw .malformedCard("card check failed")
		}

		var reader = ByteReader(outer)
		if outer.count >= 2, outer[outer.startIndex] == 0x80, outer[outer.startIndex + 1] == 0x00 {
			_ = reader.read(2)
			guard let tag = reader.readByte() else { throw .malformedCard("missing auth envelope tag") }
			switch tag {
			case 0x01:
				let issuer = try Self.readIssuer(&reader)
				guard let salt = reader.read(16) else { throw .malformedCard("truncated salt") }
				authentication = .hashListed(issuer: issuer, salt: salt)
			case 0x02:
				guard let algorithmID = reader.readByte() else { throw .malformedCard("missing alg_id") }
				let keyReference = try Self.readKeyReference(&reader)
				let binding = try Self.readBinding(&reader)
				let signatureLength = try reader.readULEB128()
				guard signatureLength >= 1 else { throw .malformedCard("empty signature") }
				guard signatureLength <= UInt64(reader.remainingCount),
					  let signature = reader.read(Int(signatureLength)) else {
					throw .malformedCard("truncated signature")
				}
				authentication = .signed(algorithmID: algorithmID, keyReference: keyReference,
										 binding: binding, signature: signature)
			default:
				throw .malformedCard("unsupported auth envelope tag 0x\(String(tag, radix: 16))")
			}
			guard reader.remainingCount >= 1 else { throw .malformedCard("missing card body") }
		}
		else {
			authentication = .unsigned
		}

		self.body = try SHC2CardBody(bytes: reader.remaining)
		self.bytes = bytes
	}

	/// Build card bytes from a body and wrapper, appending the check. Intended for tests and issuer tooling.
	public static func encode(body: SHC2CardBody, authentication: SHC2Authentication) -> Data {
		var outer = Data()
		switch authentication {
		case .unsigned:
			break
		case .hashListed(let issuer, let salt):
			let iss = Data(issuer.utf8)
			outer = Data([0x80, 0x00, 0x01, UInt8(iss.count)]) + iss + salt
		case .signed(let algorithmID, let keyReference, let binding, let signature):
			outer = Data([0x80, 0x00, 0x02, algorithmID]) + keyReference.bytes + binding.bytes
				+ ByteReader.uleb128(UInt64(signature.count)) + signature
		}
		outer += body.bytes
		return outer + Data(SHA256.hash(data: outer).prefix(2))
	}

	// MARK: Derived values

	/// For signed cards: `"shc2-sig-v1\0" || alg_id || key_ref || bind || card_body`.
	public var signingInput: Data? {
		guard case .signed(let algorithmID, let keyReference, let binding, _) = authentication else { return nil }
		return Self.signingInput(algorithmID: algorithmID, keyReference: keyReference, binding: binding, body: body)
	}

	public static func signingInput(algorithmID: UInt8, keyReference: SHC2KeyReference, binding: SHC2Binding,
									body: SHC2CardBody) -> Data {
		Data("shc2-sig-v1".utf8) + Data([0x00, algorithmID]) + keyReference.bytes + binding.bytes + body.bytes
	}

	/// For hash-listed cards: `SHA-256("shc2-hash-v1\0" || salt || card_body)`.
	public var hashListDigest: Data? {
		guard case .hashListed(_, let salt) = authentication else { return nil }
		return Self.hashListDigest(salt: salt, body: body)
	}

	public static func hashListDigest(salt: Data, body: SHC2CardBody) -> Data {
		Data(SHA256.hash(data: Data("shc2-hash-v1".utf8) + Data([0x00]) + salt + body.bytes))
	}

	/// The issuer named by the wrapper, if any (bare form, without `https://`).
	public var issuer: String? {
		switch authentication {
		case .unsigned: return nil
		case .hashListed(let issuer, _): return issuer
		case .signed(_, let keyReference, _, _): return keyReference.issuer
		}
	}

	// MARK: Wrapper field parsing

	private static func readIssuer(_ reader: inout ByteReader) throws(SHC2Error) -> String {
		guard let length = reader.readByte(), length >= 1 else { throw .malformedCard("invalid iss_len") }
		guard let raw = reader.read(Int(length)) else { throw .malformedCard("truncated issuer") }
		guard let issuer = String(data: raw, encoding: .utf8), SHC2Issuer.isValid(issuer) else {
			throw .malformedCard("invalid issuer")
		}
		return issuer
	}

	private static func readKeyReference(_ reader: inout ByteReader) throws(SHC2Error) -> SHC2KeyReference {
		guard let tag = reader.readByte() else { throw .malformedCard("missing key_ref") }
		switch tag {
		case 0x00:
			let issuer = try readIssuer(&reader)
			guard let prefix = reader.read(8) else { throw .malformedCard("truncated kid prefix") }
			return .issuerKeyID(issuer: issuer, kidPrefix: prefix)
		case 0x01:
			guard let hint = reader.read(8) else { throw .malformedCard("truncated key hint") }
			return .keyHint(hint)
		default:
			throw .malformedCard("unsupported reserved key_ref tag 0x\(String(tag, radix: 16))")
		}
	}

	private static func readBinding(_ reader: inout ByteReader) throws(SHC2Error) -> SHC2Binding {
		guard let tag = reader.readByte() else { throw .malformedCard("missing bind_kind") }
		switch tag {
		case 0x00:
			return .none
		case 0x01:
			guard let digest = reader.read(32) else { throw .malformedCard("truncated binding") }
			return .card(sha256: digest)
		default:
			throw .malformedCard("unsupported bind_kind 0x\(String(tag, radix: 16))")
		}
	}
}

/// Validation and normalization of wire issuer strings (`<host>[:<port>][/<clean-path>]`).
public enum SHC2Issuer {

	/// Whether `issuer` is a canonical bare https issuer identifier (spec/card.md §6).
	public static func isValid(_ issuer: String) -> Bool {
		guard !issuer.isEmpty, issuer.utf8.count <= 255,
			  !issuer.contains("://"), !issuer.hasPrefix("/"), !issuer.hasSuffix("/") else { return false }
		for scalar in issuer.unicodeScalars {
			if scalar.value < 0x20 || scalar.value == 0x7F { return false }
			if "@?#\\ \t\r\n".unicodeScalars.contains(scalar) { return false }
		}
		let segments = issuer.split(separator: "/", omittingEmptySubsequences: false)
		if segments.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) { return false }
		guard let url = URL(string: "https://" + issuer), let host = url.host(), !host.isEmpty else { return false }
		return true
	}

	/// Strip a leading `https://` (case-insensitive) and trailing `/` characters.
	public static func normalize(_ issuer: String) -> String {
		var value = issuer
		if value.lowercased().hasPrefix("https://") { value = String(value.dropFirst(8)) }
		while value.hasSuffix("/") { value.removeLast() }
		return value
	}

	/// The https URL for a bare wire issuer.
	public static func url(_ issuer: String) -> String {
		"https://" + issuer
	}
}

/// A bounds-checked reader over card bytes.
struct ByteReader {
	private let data: Data
	private(set) var offset: Int

	init(_ data: Data) {
		self.data = Data(data)
		self.offset = 0
	}

	var remainingCount: Int { data.count - offset }

	var remaining: Data { data.subdata(in: offset..<data.count) }

	mutating func readByte() -> UInt8? {
		guard offset < data.count else { return nil }
		defer { offset += 1 }
		return data[offset]
	}

	mutating func read(_ count: Int) -> Data? {
		guard count >= 0, remainingCount >= count else { return nil }
		defer { offset += count }
		return data.subdata(in: offset..<(offset + count))
	}

	mutating func readUInt(_ byteCount: Int) -> UInt64? {
		guard let bytes = read(byteCount) else { return nil }
		return bytes.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
	}

	/// Canonical unsigned LEB128: shortest form, at most 8 bytes, at most 2^53 - 1.
	mutating func readULEB128() throws(SHC2Error) -> UInt64 {
		var value: UInt64 = 0
		for index in 0..<8 {
			guard let byte = readByte() else { throw .malformedCard("truncated ULEB128") }
			value |= UInt64(byte & 0x7F) << (7 * UInt64(index))
			if byte & 0x80 == 0 {
				if index > 0 && byte == 0 { throw .malformedCard("ULEB128 not in shortest form") }
				guard value <= (UInt64(1) << 53) - 1 else { throw .malformedCard("ULEB128 out of range") }
				return value
			}
		}
		throw .malformedCard("ULEB128 longer than 8 bytes")
	}

	static func uleb128(_ value: UInt64) -> Data {
		var value = value
		var bytes = Data()
		repeat {
			var byte = UInt8(value & 0x7F)
			value >>= 7
			if value != 0 { byte |= 0x80 }
			bytes.append(byte)
		} while value != 0
		return bytes
	}
}
