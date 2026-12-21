//
//  TrustManager.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 12/10/25.
//

import Foundation
import Observation
import OSLog

/// Errors raised while loading trusted issuer directories.
public enum TrustError: Error, Equatable, Sendable, LocalizedError {
	case directoryNotFound(String)
	case invalidDirectory(String)

	public var errorDescription: String? {
		switch self {
		case .directoryNotFound(let name): return "Issuer directory '\(name)' was not found."
		case .invalidDirectory(let name): return "Issuer directory '\(name)' could not be read."
		}
	}
}

/**
 Observable holder of the app's trusted issuer directories.

 Verifiers take the `Sendable` ``registry`` value, so verification never touches main-actor state.
 */
@MainActor @Observable
public final class TrustManager {

	public init() { }

	/// The current trusted issuer registry.
	public private(set) var registry = TrustedIssuerRegistry()

	/// key = iss, value = IssuerInfo
	public var issuerMap: [String: IssuerInfo] { registry.issuers }

	/// Load VCI-format directory snapshots (JSON files) from `bundle` resources.
	public func addIssuerDirectories(fileNames: [String], bundle: Bundle = .main) async throws {
		for fileName in fileNames {
			guard let url = bundle.url(forResource: fileName, withExtension: "json") else {
				Logger.verification.error("Issuer directory '\(fileName)' not found in bundle.")
				throw TrustError.directoryNotFound(fileName)
			}
			try await addIssuerDirectory(contentsOf: url)
		}
	}

	/// Load a VCI-format directory snapshot from a file or remote URL.
	public func addIssuerDirectory(contentsOf url: URL) async throws {
		let data: Data
		if url.isFileURL {
			data = try Data(contentsOf: url)
		}
		else {
			(data, _) = try await URLSession.shared.data(from: url)
		}
		try addIssuerDirectory(data: data, name: url.lastPathComponent)
	}

	/// Load a VCI-format directory snapshot from JSON data. All issuers in it are marked trusted.
	public func addIssuerDirectory(data: Data, name: String = "directory") throws {
		let snapshot: IssuerDirectorySnapshot
		do {
			snapshot = try JSONDecoder().decode(IssuerDirectorySnapshot.self, from: data)
		}
		catch {
			throw TrustError.invalidDirectory(name)
		}
		registry.add(snapshot: snapshot, trusted: true)
		Logger.verification.info("Loaded issuer directory '\(name)' with \(snapshot.issuerInfo.count) entries.")
		if snapshot.skippedIssuerCount > 0 {
			Logger.verification.warning("Skipped \(snapshot.skippedIssuerCount) malformed issuer entries in directory '\(name)'; they are not trusted.")
		}
	}

	public func addIssuer(_ issuerInfo: IssuerInfo) {
		registry.add(issuerInfo)
	}

	public func issuer(iss: String?) -> IssuerInfo? {
		guard let iss else { return nil }
		return registry.issuer(for: iss)
	}

	public func issuerName(iss: String?) -> String? {
		guard let iss, let info = registry.issuer(for: iss) else { return nil }
		return info.issuer.name
	}

	public func isTrusted(iss: String?) -> Bool {
		guard let iss else { return false }
		return registry.isTrusted(iss)
	}
}
