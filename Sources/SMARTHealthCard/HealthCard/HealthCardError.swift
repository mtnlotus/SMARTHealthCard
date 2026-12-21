//
//  HealthCardError.swift
//  SMARTHealthCard
//

import Foundation

/// Errors raised while reading or verifying SMART Health Cards.
public enum HealthCardError: Error, Equatable, Sendable, LocalizedError {

	/// The `shc:/` numeric QR value is malformed.
	case invalidNumericEncoding(String)

	/// The `.smart-health-card` file or `verifiableCredential` array is malformed.
	case invalidFile(String)

	/// The JWS payload is not a valid SMART Health Card payload.
	case invalidPayload(String)

	/// The issuer URL is not usable (e.g. not `https`).
	case invalidIssuerURL(String)

	/// The issuer's key set could not be retrieved.
	case keyRetrievalFailed(String)

	/// The issuer's revocation list could not be retrieved.
	case revocationListUnavailable(String)

	/// A JOSE-level error (decoding, decompression, keys).
	case jose(JOSEError)

	public var errorDescription: String? {
		switch self {
		case .invalidNumericEncoding(let reason):
			return "Invalid SMART Health Card QR code: \(reason)"
		case .invalidFile(let reason):
			return "Invalid SMART Health Card file: \(reason)"
		case .invalidPayload(let reason):
			return "Invalid SMART Health Card data: \(reason)"
		case .invalidIssuerURL(let iss):
			return "Invalid issuer URL: \(iss)"
		case .keyRetrievalFailed(let reason):
			return "Unable to retrieve issuer keys: \(reason)"
		case .revocationListUnavailable(let reason):
			return "Unable to retrieve revocation list: \(reason)"
		case .jose(let error):
			return error.errorDescription
		}
	}
}
