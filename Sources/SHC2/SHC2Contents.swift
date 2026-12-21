//
//  SHC2Contents.swift
//  SHC2
//
//  Card body decoding. Only the built-in `raw` codec is implemented; the `fhir` (MKV1 Pack) codec and
//  hash-addressed WebAssembly codecs can be supplied through `SHC2Codec`.
//

import Foundation
import ModelsR4
import SMARTHealthCard

/**
 The clinical contents of a card: a FHIR Bundle, an embedded SMART Health Link, or both (spec/codec-abi.md §4).
 */
public struct SHC2Contents: Sendable {
	public let bundle: ModelsR4.Bundle?
	public let shlink: HealthLinkPayload?
	/// The decoded JSON envelope.
	public let json: Data

	/// The embedded link, if any, as a resolvable ``HealthLink``.
	public var healthLink: HealthLink? {
		shlink.map { HealthLink(payload: $0) }
	}
}

/// A decoder for one codec reference.
public protocol SHC2Codec: Sendable {
	/// Return the JSON clinical envelope (`{"bundle": ..., "shlink": ...}`) for `input`.
	func decode(_ input: Data) throws -> Data
}

/// The built-in `raw` codec (ID 1): codec input passes through untouched.
public struct SHC2RawCodec: SHC2Codec {
	public init() {}
	public func decode(_ input: Data) throws -> Data { input }
}

/// Codec dispatch. Authentication must always be checked before calling ``decode(_:)``.
public struct SHC2CodecRegistry: Sendable {

	public var codecs: [SHC2CodecReference: any SHC2Codec]

	/// A registry containing only the built-in `raw` codec.
	public init(codecs: [SHC2CodecReference: any SHC2Codec] = [.raw: SHC2RawCodec()]) {
		self.codecs = codecs
	}

	public func supports(_ codec: SHC2CodecReference) -> Bool {
		codecs[codec] != nil
	}

	/// Decode a body, returning `nil` if no codec is registered for it.
	public func decode(_ body: SHC2CardBody) throws -> SHC2Contents? {
		guard let codec = codecs[body.codec] else { return nil }
		let json = try codec.decode(body.codecInput)

		struct Envelope: Decodable {
			let bundle: ModelsR4.Bundle?
			let shlink: HealthLinkPayload?
		}
		let envelope = try JSONDecoder().decode(Envelope.self, from: json)
		return SHC2Contents(bundle: envelope.bundle, shlink: envelope.shlink, json: json)
	}
}
