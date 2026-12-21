//
//  HealthLinkResolver.swift
//  SMARTHealthCard
//
//  Resolves SMART Health Links to decrypted files.
//

import Foundation
import ModelsR4
import OSLog

/// A decrypted file shared through a SMART Health Link.
public struct HealthLinkFile: Sendable {

	public enum Content: Sendable {
		/// `application/smart-health-card`: verify with ``HealthCardVerifier``.
		case healthCards(HealthCardSet)
		/// `application/fhir+json`: an unsigned FHIR resource (typically a Bundle).
		case fhirResource(ResourceProxy)
		/// `application/smart-api-access`
		case apiAccess(SMARTAPIAccess)
		/// `application/shc2`: raw card bytes, verified by the SHC2 module.
		case shc2(Data)
		/// Any other content type, undecoded.
		case other(Data)
	}

	public let contentType: HealthLinkContentType
	/// The decrypted (and decompressed) bytes.
	public let data: Data
	public let content: Content
	public let lastUpdated: Date?
}

/// The result of resolving a SMART Health Link.
public struct HealthLinkResolution: Sendable {
	/// The manifest, unless the link used the `U` (direct file) flag.
	public let manifest: HealthLinkManifest?
	public let files: [HealthLinkFile]
	/// Server polling hint from `Retry-After`, for long-term (`L`) links.
	public let retryAfter: TimeInterval?
}

/**
 Resolves SMART Health Links: requests the manifest (or the single file for `U` links), fetches and decrypts each file,
 and decodes known content types.

 All local checks (expiry, key, https, passcode presence, version) happen **before** any network request.
 */
public struct HealthLinkResolver: Sendable {

	public var httpClient: any HTTPClient

	/// Limit on each decrypted, decompressed file.
	public var maxFileBytes = DecompressionLimit.healthLink

	/// Manifest `location` URLs must be fetched within this interval of the manifest request.
	public var locationLifetime: TimeInterval = 60 * 60

	/// Clock, replaceable for tests.
	public var now: @Sendable () -> Date = { .now }

	public init(httpClient: any HTTPClient = URLSessionHTTPClient()) {
		self.httpClient = httpClient
	}

	/**
	 Resolve `link`.

	 - Parameters:
	   - recipient: shown to the sharer, e.g. the app or organization name.
	   - passcode: required when the link has the `P` flag.
	   - embeddedLengthMax: ask the server to return larger files by `location`.
	 */
	public func resolve(_ link: HealthLink, recipient: String, passcode: String? = nil,
						embeddedLengthMax: Int? = nil) async throws(HealthLinkError) -> HealthLinkResolution {
		let payload = link.payload
		try payload.validate()
		if payload.isExpired(at: now()), let exp = payload.expirationDate {
			throw .expired(exp)
		}
		if payload.flags.contains(.passcode), passcode?.isEmpty ?? true {
			throw .passcodeRequired
		}
		let key = try payload.keyData()
		guard let url = URL(string: payload.url) else { throw .invalidPayload("Invalid url") }

		if payload.flags.contains(.directFile) {
			return try await resolveDirectFile(url: url, key: key, recipient: recipient)
		}
		return try await resolveManifest(url: url, key: key, request: HealthLinkManifestRequest(
			recipient: recipient, passcode: passcode, embeddedLengthMax: embeddedLengthMax))
	}

	// MARK: Manifest

	private func resolveManifest(url: URL, key: Data,
								 request body: HealthLinkManifestRequest) async throws(HealthLinkError) -> HealthLinkResolution {
		var request = URLRequest(url: url)
		request.httpMethod = "POST"
		request.setValue("application/json", forHTTPHeaderField: "Content-Type")
		request.httpBody = try? JSONEncoder().encode(body)

		let requestedAt = now()
		let (data, response) = try await send(request)
		try Self.checkStatus(response, body: data)

		let manifest: HealthLinkManifest
		do {
			manifest = try JSONDecoder().decode(HealthLinkManifest.self, from: data)
		}
		catch {
			throw .invalidManifest(String(describing: error))
		}

		var files: [HealthLinkFile] = []
		for entry in manifest.files ?? [] {
			let jweText: String
			if let embedded = entry.embedded {
				jweText = embedded
			}
			else if let location = entry.location {
				guard let locationURL = URL(string: location), locationURL.isHTTPS else {
					throw .invalidFileEntry("'location' must be an https URL")
				}
				guard now().timeIntervalSince(requestedAt) <= locationLifetime else {
					throw .locationExpired
				}
				jweText = try await fetchFile(locationURL)
			}
			else {
				throw .invalidFileEntry("Missing 'embedded' or 'location'")
			}
			files.append(try decryptFile(jweText, key: key, manifestType: entry.type, lastUpdated: entry.lastUpdatedDate))
		}

		return HealthLinkResolution(manifest: manifest, files: files, retryAfter: Self.retryAfter(response))
	}

	// MARK: Direct file (U flag)

	private func resolveDirectFile(url: URL, key: Data, recipient: String) async throws(HealthLinkError) -> HealthLinkResolution {
		guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
			throw .invalidPayload("Invalid url")
		}
		components.queryItems = (components.queryItems ?? []) + [URLQueryItem(name: "recipient", value: recipient)]
		guard let fileURL = components.url else { throw .invalidPayload("Invalid url") }

		let jweText = try await fetchFile(fileURL)
		let file = try decryptFile(jweText, key: key, manifestType: nil, lastUpdated: nil)
		return HealthLinkResolution(manifest: nil, files: [file], retryAfter: nil)
	}

	// MARK: Helpers

	private func fetchFile(_ url: URL) async throws(HealthLinkError) -> String {
		var request = URLRequest(url: url)
		request.setValue("application/jose", forHTTPHeaderField: "Accept")
		let (data, response) = try await send(request)
		try Self.checkStatus(response, body: data)
		guard let text = String(data: data, encoding: .utf8) else {
			throw .invalidFile("File is not text")
		}
		return text
	}

	private func send(_ request: URLRequest) async throws(HealthLinkError) -> (Data, HTTPURLResponse) {
		do {
			return try await httpClient.send(request)
		}
		catch {
			throw .network(error.localizedDescription)
		}
	}

	func decryptFile(_ jweText: String, key: Data, manifestType: HealthLinkContentType?,
					 lastUpdated: Date?) throws(HealthLinkError) -> HealthLinkFile {
		let jwe: JWE
		let plaintext: Data
		do {
			jwe = try JWE(compactSerialization: jweText)
			// The effective type is the manifest's contentType, then the JWE cty.
			let type = manifestType ?? jwe.header.cty.map(HealthLinkContentType.init)
			if type == .shc2, jwe.header.zip != nil {
				throw HealthLinkError.invalidFile("application/shc2 files must not be compressed")
			}
			plaintext = try jwe.decrypt(key: key, maxBytes: maxFileBytes)
		}
		catch let error as HealthLinkError {
			throw error
		}
		catch {
			throw .invalidFile(error.localizedDescription)
		}

		let type = manifestType ?? jwe.header.cty.map(HealthLinkContentType.init) ?? .other("")
		return HealthLinkFile(contentType: type, data: plaintext,
							  content: try Self.decodeContent(plaintext, type: type), lastUpdated: lastUpdated)
	}

	static func decodeContent(_ data: Data, type: HealthLinkContentType) throws(HealthLinkError) -> HealthLinkFile.Content {
		do {
			switch type {
			case .smartHealthCard:
				return .healthCards(try HealthCardSet(fileData: data))
			case .fhirJSON:
				return .fhirResource(try JSONDecoder().decode(ResourceProxy.self, from: data))
			case .smartAPIAccess:
				return .apiAccess(try JSONDecoder().decode(SMARTAPIAccess.self, from: data))
			case .shc2:
				return .shc2(data)
			case .other:
				return .other(data)
			}
		}
		catch {
			throw .invalidFile("Unable to decode \(type) content: \(error.localizedDescription)")
		}
	}

	static func checkStatus(_ response: HTTPURLResponse, body: Data) throws(HealthLinkError) {
		switch response.statusCode {
		case 200..<300:
			return
		case 401:
			struct Remaining: Decodable { let remainingAttempts: Int? }
			let remaining = try? JSONDecoder().decode(Remaining.self, from: body)
			throw .invalidPasscode(remainingAttempts: remaining?.remainingAttempts)
		case 404:
			throw .linkInactive
		case 429:
			throw .rateLimited(retryAfter: retryAfter(response))
		default:
			throw .httpStatus(response.statusCode)
		}
	}

	/// Parse `Retry-After` as delta-seconds or an HTTP-date.
	static func retryAfter(_ response: HTTPURLResponse) -> TimeInterval? {
		guard let value = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespaces) else {
			return nil
		}
		if let seconds = TimeInterval(value) {
			return Swift.max(0, seconds)
		}
		let formatter = DateFormatter()
		formatter.locale = Locale(identifier: "en_US_POSIX")
		formatter.timeZone = TimeZone(identifier: "GMT")
		formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
		return formatter.date(from: value).map { Swift.max(0, $0.timeIntervalSinceNow) }
	}
}
