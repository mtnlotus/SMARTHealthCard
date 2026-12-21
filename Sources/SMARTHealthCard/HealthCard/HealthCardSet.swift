//
//  HealthCardSet.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 11/15/25.
//

import Foundation

/**
 The JSON content of a `.smart-health-card` file (MIME `application/smart-health-card`): an array of compact JWS strings.
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/cards-specification.html#via-file-download
 */
public struct HealthCardSet: Codable, Hashable, Sendable {

	/// The media type of a SMART Health Card file.
	public static let contentType = "application/smart-health-card"

	public let verifiableCredential: [String]

	public init(verifiableCredential: [String]) {
		self.verifiableCredential = verifiableCredential
	}

	public init(jwsList: [JWS]) {
		self.verifiableCredential = jwsList.map(\.compactSerialization)
	}

	/// Decode `.smart-health-card` file data.
	public init(fileData: Data) throws(HealthCardError) {
		do {
			self = try JSONDecoder().decode(HealthCardSet.self, from: fileData)
		}
		catch {
			throw .invalidFile("Expected a JSON object with a 'verifiableCredential' array")
		}
	}

	/// Encode as `.smart-health-card` file data.
	public func fileData() throws -> Data {
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
		return try encoder.encode(self)
	}

	/// Parse every credential as a JWS (signatures are not verified).
	public func jwsList(maxPayloadBytes: Int = DecompressionLimit.healthCard) throws(HealthCardError) -> [JWS] {
		var result: [JWS] = []
		for credential in verifiableCredential {
			do {
				result.append(try JWS(compactSerialization: credential, maxPayloadBytes: maxPayloadBytes))
			}
			catch {
				throw .jose(error)
			}
		}
		return result
	}
}
