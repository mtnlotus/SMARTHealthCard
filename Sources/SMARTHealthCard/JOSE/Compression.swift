/*
See the LICENSE.txt file for this sample’s licensing information.

Abstract:
Raw DEFLATE (RFC 1951) compression with decompression size limits, adapted from the WWDC21 sample.
*/

import Foundation
import Compression

/// Size limits applied when inflating untrusted content.
public enum DecompressionLimit {
	/// Default limit for SMART Health Card JWS payloads (1 MiB).
	public static let healthCard = 1 << 20
	/// Default limit for SMART Health Link files (32 MiB).
	public static let healthLink = 32 << 20
}

extension Data {

	/**
	 Compress with raw DEFLATE (RFC 1951, no zlib or gzip header), as required by SMART Health Cards (`zip: "DEF"`).

	 - Note: Apple's `COMPRESSION_ZLIB` algorithm produces and consumes *raw* DEFLATE streams.
	 */
	public func rawDeflate() throws(JOSEError) -> Data {
		do {
			var compressed = Data()
			let filter = try OutputFilter(.compress, using: .zlib) { (chunk: Data?) in
				if let chunk { compressed.append(chunk) }
			}
			try filter.write(self)
			try filter.finalize()
			return compressed
		}
		catch {
			throw .compressionFailed
		}
	}

	/**
	 Decompress raw DEFLATE data, failing if the output would exceed `maxBytes`.

	 The limit protects against decompression bombs in untrusted input.
	 */
	public func rawInflate(maxBytes: Int) throws(JOSEError) -> Data {
		var decompressed = Data()
		var exceeded = false
		do {
			let filter = try OutputFilter(.decompress, using: .zlib) { (chunk: Data?) in
				guard let chunk else { return }
				guard decompressed.count + chunk.count <= maxBytes else {
					exceeded = true
					throw JOSEError.sizeLimitExceeded(limit: maxBytes)
				}
				decompressed.append(chunk)
			}
			// Feed in pages so the size limit is enforced before large allocations.
			let pageSize = 4096
			var index = startIndex
			while index < endIndex {
				let end = Swift.min(index + pageSize, endIndex)
				try filter.write(self[index..<end])
				index = end
			}
			try filter.finalize()
		}
		catch {
			throw exceeded ? .sizeLimitExceeded(limit: maxBytes) : .compressionFailed
		}
		return decompressed
	}
}
