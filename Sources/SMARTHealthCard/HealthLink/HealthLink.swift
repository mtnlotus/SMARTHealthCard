//
//  HealthLink.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 12/28/25.
//

import CoreGraphics
import Foundation

/**
 A SMART Health Link: an `shlink:/` URI, optionally prefixed by a viewer URL (`https://viewer.example#shlink:/...`).
 See https://hl7.org/fhir/uv/smart-health-cards-and-links/links-specification.html
 */
public struct HealthLink: Hashable, Sendable {

	public static let scheme = "shlink:/"

	public let payload: HealthLinkPayload

	/// The viewer URL prefix (everything before `#`), if the link was received in that form.
	public let viewerPrefix: String?

	public init(payload: HealthLinkPayload, viewerPrefix: String? = nil) {
		self.payload = payload
		self.viewerPrefix = viewerPrefix
	}

	/**
	 Parse a bare `shlink:/...` URI or a viewer URL whose fragment is `shlink:/...`.

	 The payload is validated (key length, https `url`, flags, label, version).
	 */
	public init(uri text: some StringProtocol) throws(HealthLinkError) {
		let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
		let viewerPrefix: String?
		let shlink: Substring
		if let hash = trimmed.firstIndex(of: "#"), trimmed[trimmed.index(after: hash)...].hasPrefix(Self.scheme) {
			viewerPrefix = String(trimmed[..<hash])
			shlink = trimmed[trimmed.index(after: hash)...]
		}
		else if trimmed.hasPrefix(Self.scheme) {
			viewerPrefix = nil
			shlink = Substring(trimmed)
		}
		else {
			throw .invalidLink("Expected 'shlink:/'")
		}

		let encoded = shlink.dropFirst(Self.scheme.count)
		let payload: HealthLinkPayload
		do {
			payload = try JSONDecoder().decode(HealthLinkPayload.self, from: try Base64URL.decode(encoded))
		}
		catch {
			throw .invalidLink("Payload is not base64url-encoded JSON")
		}
		try payload.validate()
		self.init(payload: payload, viewerPrefix: viewerPrefix)
	}

	/// The bare `shlink:/` URI.
	public var uri: String {
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
		let json = (try? encoder.encode(payload)) ?? Data()
		return Self.scheme + Base64URL.encode(json)
	}

	/// The link prefixed with a viewer URL, e.g. `https://viewer.example/#shlink:/...`.
	public func viewerURL(prefix: String) -> String {
		prefix + "#" + uri
	}

	/// The link as received: with the viewer prefix if there was one.
	public var absoluteString: String {
		viewerPrefix.map(viewerURL(prefix:)) ?? uri
	}

	/// A QR code for the link, using error correction level M as the specification requires.
	public func qrCodeImage(scale: CGFloat = 8) -> CGImage? {
		QRCode.image(for: absoluteString, correctionLevel: .medium, scale: scale)
	}
}
