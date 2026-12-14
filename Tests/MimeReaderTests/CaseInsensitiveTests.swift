//
//  CaseInsensitiveTests.swift
//
//
//  Created by Hugh Bellamy on 14/12/2026.
//

@testable import MimeReader
import XCTest

/// Header field names, parameter names and Content-IDs compare ASCII letters without case, and nothing else.
final class CaseInsensitiveTests: XCTestCase {
    func testCaseInsensitiveEquals() {
        XCTAssertTrue("Content-Type".caseInsensitiveEquals("content-TYPE"))
        XCTAssertTrue("".caseInsensitiveEquals(""))
        XCTAssertTrue("a1@Z".caseInsensitiveEquals("A1@z"))
        XCTAssertFalse("Content-Type".caseInsensitiveEquals("Content-Typ"))
        XCTAssertFalse("abc".caseInsensitiveEquals("abd"))
        // Bytes that differ only in bit 0x20 but are not letters: "@" and "`", "[" and "{", "1" and "\u{11}".
        XCTAssertFalse("@".caseInsensitiveEquals("`"))
        XCTAssertFalse("[".caseInsensitiveEquals("{"))
        XCTAssertFalse("1".caseInsensitiveEquals("\u{11}"))
        // Non-ASCII text compares byte for byte.
        XCTAssertTrue("é".caseInsensitiveEquals("é"))
        XCTAssertFalse("é".caseInsensitiveEquals("É"))
    }
}
