//
//  SHC2Error.swift
//  SHC2
//
//  EXPERIMENTAL: implements the SMART Health Cards vNext ("SHC2") proposal at
//  https://github.com/jmandel/shc2-poc, pinned to commit 8ade575c67ee163c1b86706a71b91e6e5f2dfbd7.
//

import Foundation

/// Errors that cause an SHC2 card or transport string to be refused outright.
public enum SHC2Error: Error, Equatable, Sendable, LocalizedError {

	/// The text is not a recognizable `shc2:/` QR or link value.
	case invalidTransport(String)

	/// The card bytes are structurally invalid (bad check, truncation, reserved tags, non-canonical integers...).
	case malformedCard(String)

	/// An evidence snapshot is malformed, unverifiable, stale, or a rollback.
	case invalidEvidence(String)

	public var errorDescription: String? {
		switch self {
		case .invalidTransport(let reason): return "Invalid SHC2 text: \(reason)"
		case .malformedCard(let reason): return "Invalid SHC2 card: \(reason)"
		case .invalidEvidence(let reason): return "Invalid SHC2 evidence: \(reason)"
		}
	}
}
