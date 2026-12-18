//
//  UUEncodedFileTests.swift
//  MimeReaderTests
//
//  Resources/uuencoded.eml has files written with Python's binascii.b2a_uu: one in the usual form, one whose lines lost
//  their trailing spaces, one with backquotes for 0, one in the base64 form, and a block with no end line.
//

import Foundation
import MimeReader
import XCTest

final class UUEncodedFileTests: XCTestCase {
    static let table = Data((0..<3).flatMap { _ in (0...255).map(UInt8.init) } + Array("tail".utf8))

    func testFilesAreDecoded() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "uuencoded", withExtension: "eml"))
        let entity = MimeEntity(data: try Data(contentsOf: url))
        let (text, files) = try XCTUnwrap(entity.textBodyAndUUEncodedFiles)

        XCTAssertEqual(files.map(\.name), ["table.bin", "note.txt", "backquote.bin", "base64.bin"])
        XCTAssertEqual(files[0].data, Self.table)
        XCTAssertEqual(files[0].mode, "644")
        XCTAssertFalse(files[0].isBase64)
        XCTAssertEqual(String(decoding: files[1].data, as: UTF8.self), "Hello from 1994.\n")
        XCTAssertEqual(files[1].mode, "600")
        XCTAssertEqual(files[2].data, Self.table.prefix(100))
        XCTAssertEqual(files[3].data, Self.table.prefix(200))
        XCTAssertTrue(files[3].isBase64)

        XCTAssertTrue(text.contains("Here are the files from yesterday."))
        XCTAssertTrue(text.contains("And the note"))
        XCTAssertFalse(text.contains("begin 644 table.bin"))
        XCTAssertFalse(text.contains("===="))
        // A block with no end line stays in the text.
        XCTAssertTrue(text.contains("begin 644 unfinished.bin"))
        XCTAssertTrue(text.contains("Thanks,"))
    }

    func testTextWithoutFilesIsUnchanged() {
        let text = "Let's begin 644 tasks tomorrow.\nend\n"
        let (result, files) = UUEncodedFile.extract(from: text)
        XCTAssertEqual(result, text)
        XCTAssertTrue(files.isEmpty)
    }

    func testABeginLineNeedsAnOctalMode() {
        let (_, files) = UUEncodedFile.extract(from: "begin 999 x.bin\n#86)C\n`\nend\n")
        XCTAssertTrue(files.isEmpty)
        let (_, decoded) = UUEncodedFile.extract(from: "begin 644 x.bin\n#86)C\n`\nend\n")
        XCTAssertEqual(decoded.first?.data, Data("abc".utf8))
    }

    func testAnEmptyFile() {
        let (text, files) = UUEncodedFile.extract(from: "Before\nbegin 644 empty\n`\nend\nAfter\n")
        XCTAssertEqual(files.first?.data, Data())
        XCTAssertEqual(text, "Before\nAfter\n")
    }
}
