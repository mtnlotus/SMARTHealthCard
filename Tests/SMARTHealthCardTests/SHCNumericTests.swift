//
//  SHCNumericTests.swift
//  SMARTHealthCardTests
//

import Foundation
import Testing
@testable import SMARTHealthCard

@Suite struct SHCNumericTests {

	@Test func encodesSpecExample() throws {
		#expect(try SHCNumeric.encode(Fixtures.exampleJWS()) == Fixtures.exampleQR())
	}

	@Test func decodesSpecExample() throws {
		#expect(try SHCNumeric.decode(Fixtures.exampleQR()) == Fixtures.exampleJWS())
	}

	@Test func characterMapping() throws {
		// '-' (45) → 00, '3' → 06, 'z' → 77
		#expect(try SHCNumeric.encode("-3z") == "shc:/000677")
		#expect(try SHCNumeric.decode("shc:/000677") == "-3z")
	}

	@Test func toleratesWhitespaceAndUppercasePrefix() throws {
		#expect(try SHCNumeric.decode("  SHC:/000677\n") == "-3z")
		#expect(try SHCNumeric.decode("shc:/1/1/000677") == "-3z")
	}

	@Test(arguments: [
		"000677",           // missing prefix
		"shc:/",            // empty
		"shc:/067",         // odd length
		"shc:/06a7",        // non-digit
		"shc:/78",          // out of range (> 77)
		"shc:/99",
		"shc:/1/2/0677",    // one chunk of two
		"shc:/a/b/0677",    // bad chunk header
		"shc:/1/2/3/0677",  // bad structure
	])
	func rejectsMalformedInput(_ input: String) {
		#expect(throws: HealthCardError.self) {
			try SHCNumeric.decode(input)
		}
	}

	@Test func rejectsCharactersOutsideJWSAlphabet() {
		// '+' (43) is below the offset; '{' (123) is above 'z'. Previously these trapped on UInt8 underflow.
		#expect(throws: HealthCardError.self) { try SHCNumeric.encode("a+b") }
		#expect(throws: HealthCardError.self) { try SHCNumeric.encode("a{b") }
	}

	@Test func combinesChunksInAnyOrder() throws {
		let qr = try Fixtures.exampleQR()
		let digits = String(qr.dropFirst(5))
		let third = (digits.count / 3) & ~1
		let parts = [
			String(digits.prefix(third)),
			String(digits.dropFirst(third).prefix(third)),
			String(digits.dropFirst(2 * third)),
		]
		let chunks = parts.enumerated().map { "shc:/\($0.offset + 1)/3/\($0.element)" }
		#expect(try SHCNumeric.decode(chunks: [chunks[2], chunks[0], chunks[1]]) == Fixtures.exampleJWS())
	}

	@Test func rejectsIncompleteOrInconsistentChunks() {
		#expect(throws: HealthCardError.self) { try SHCNumeric.decode(chunks: []) }
		#expect(throws: HealthCardError.self) { try SHCNumeric.decode(chunks: ["shc:/1/3/00", "shc:/2/3/00"]) }
		#expect(throws: HealthCardError.self) { try SHCNumeric.decode(chunks: ["shc:/1/2/00", "shc:/1/2/00"]) }
		#expect(throws: HealthCardError.self) { try SHCNumeric.decode(chunks: ["shc:/1/2/00", "shc:/2/3/00"]) }
	}
}
