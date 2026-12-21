//
//  HTTPClient.swift
//  SMARTHealthCard
//

import Foundation

/// Minimal HTTP abstraction so network access can be replaced in tests or customized by apps.
public protocol HTTPClient: Sendable {
	/// Perform `request` and return the body and HTTP response. Non-2xx statuses are returned, not thrown.
	func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/**
 The default ``HTTPClient`` backed by an ephemeral `URLSession`.

 Cookies, credentials, and caches are not persisted. By default redirects are not followed, so a request is never
 silently sent somewhere other than the URL derived from the card or link.
 */
public final class URLSessionHTTPClient: HTTPClient {

	private let session: URLSession
	private let maxResponseBytes: Int

	public init(timeout: TimeInterval = 15, maxResponseBytes: Int = 64 << 20, followRedirects: Bool = false) {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.timeoutIntervalForRequest = timeout
		configuration.timeoutIntervalForResource = timeout * 2
		configuration.httpShouldSetCookies = false
		configuration.urlCredentialStorage = nil
		configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
		self.session = URLSession(configuration: configuration, delegate: followRedirects ? nil : NoRedirectDelegate(),
								  delegateQueue: nil)
		self.maxResponseBytes = maxResponseBytes
	}

	public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
		let (data, response) = try await session.data(for: request)
		guard let http = response as? HTTPURLResponse else {
			throw URLError(.badServerResponse)
		}
		guard data.count <= maxResponseBytes else {
			throw URLError(.dataLengthExceedsMaximum)
		}
		return (data, http)
	}
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
	func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
					newRequest request: URLRequest) async -> URLRequest? {
		nil
	}
}

extension URL {
	/// `true` if the scheme is `https`.
	var isHTTPS: Bool { scheme?.lowercased() == "https" }
}
