//
//  HealthLinkError.swift
//  SMARTHealthCard
//

import Foundation

/// Errors raised while parsing or resolving SMART Health Links.
public enum HealthLinkError: Error, Equatable, Sendable, LocalizedError {

	/// The text is not an `shlink:/` URI (optionally behind a viewer URL).
	case invalidLink(String)

	/// The decoded payload violates the specification.
	case invalidPayload(String)

	/// The link uses a protocol version newer than this implementation supports.
	case unsupportedVersion(Int)

	/// The link's `exp` has passed.
	case expired(Date)

	/// The link requires a passcode (`P` flag) and none was supplied.
	case passcodeRequired

	/// The server rejected the passcode (HTTP 401).
	case invalidPasscode(remainingAttempts: Int?)

	/// The link is no longer active (HTTP 404).
	case linkInactive

	/// The server is rate-limiting requests (HTTP 429).
	case rateLimited(retryAfter: TimeInterval?)

	/// An unexpected HTTP status.
	case httpStatus(Int)

	/// The manifest could not be decoded.
	case invalidManifest(String)

	/// A manifest file entry has neither `embedded` nor `location`, or uses a non-https location.
	case invalidFileEntry(String)

	/// A `location` URL was not fetched within one hour of the manifest request.
	case locationExpired

	/// A file could not be decrypted or decoded.
	case invalidFile(String)

	/// A transport error.
	case network(String)

	public var errorDescription: String? {
		switch self {
		case .invalidLink(let reason): return "Invalid SMART Health Link: \(reason)"
		case .invalidPayload(let reason): return "Invalid SMART Health Link: \(reason)"
		case .unsupportedVersion(let v): return "This SMART Health Link uses version \(v), which is not supported. Please update the app."
		case .expired(let date): return "This SMART Health Link expired on \(date.formatted())."
		case .passcodeRequired: return "This SMART Health Link requires a passcode."
		case .invalidPasscode(let remaining):
			if let remaining { return "Incorrect passcode. \(remaining) attempts remaining." }
			return "Incorrect passcode."
		case .linkInactive: return "This SMART Health Link is no longer active."
		case .rateLimited: return "Too many requests. Please try again later."
		case .httpStatus(let status): return "The SMART Health Link server returned HTTP \(status)."
		case .invalidManifest(let reason): return "Invalid SMART Health Link manifest: \(reason)"
		case .invalidFileEntry(let reason): return "Invalid SMART Health Link file entry: \(reason)"
		case .locationExpired: return "The file link expired; please resolve the SMART Health Link again."
		case .invalidFile(let reason): return "Unable to read shared file: \(reason)"
		case .network(let reason): return "Network error: \(reason)"
		}
	}
}
