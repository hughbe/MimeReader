//
//  MimeWriterTests.swift
//  MimeReaderTests
//

import XCTest
@testable import MimeReader

final class MimeWriterTests: XCTestCase {
    func testMessage() throws {
        let image = Data((0..<500).map { UInt8($0 % 256) })
        let attached = MimePart.text("Inner").withHeaders([MimeHeader(name: "Subject", text: "Attached one")]).messageData()
        let html = "<p>Gr\u{FC}\u{DF}e aus K\u{F6}ln <img src=\"cid:logo@example\"></p>"
        let text = "Gr\u{FC}\u{DF}e aus K\u{F6}ln, with a line long enough that quoted-printable has to break it before it ends = here \n\nFrom here on\n"
        var message = MimePart(mixed: [
            MimePart(alternatives: [
                .text(text),
                MimePart(related: [.html(html), .attachment(image, name: "logo.png", type: "image/png", contentId: "logo@example", isInline: true)]),
            ]),
            .attachment(Data("a;b".utf8), name: "Übersicht \"neu\".csv", type: "text/csv"),
            .attachedMessage(attached, name: nil),
        ])
        let date = Date(timeIntervalSince1970: 1_797_939_125)
        message.headers = [
            MimeHeader(name: "From", addresses: [MailAddress(name: "Smith, Anna", address: "anna@example.com")]),
            MimeHeader(name: "To", addresses: [MailAddress(name: "J\u{F6}rg M\u{FC}ller", address: "joerg@example.com"), MailAddress(name: nil, address: "b@example.com"),
                                               MailAddress(name: "Undisclosed", address: nil)]),
            MimeHeader(name: "Subject", text: "Angebot f\u{FC}r das vierte Quartal, mit einem Betreff, der l\u{E4}nger als eine Zeile ist \u{1F600}"),
            MimeHeader(name: "Date", date: date),
            // The writer's own fields win.
            MimeHeader(name: "Content-Type", rawValue: "text/plain"),
        ]

        let data = message.messageData()
        XCTAssertEqual(data, message.messageData())
        XCTAssertTrue(TransferEncoding.isSevenBit(data))
        let lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\r\n")
        XCTAssertLessThanOrEqual(try XCTUnwrap(lines.map(\.utf8.count).max()), 100)

        let read = MimeEntity(data: data)
        XCTAssertEqual(read.allIssues, [])
        XCTAssertEqual(read.contentType.mimeType, "multipart/mixed")
        XCTAssertEqual(read.headers(named: "Content-Type").count, 1)
        XCTAssertEqual(read.header("MIME-Version"), "1.0")
        XCTAssertEqual(read.subject, "Angebot f\u{FC}r das vierte Quartal, mit einem Betreff, der l\u{E4}nger als eine Zeile ist \u{1F600}")
        XCTAssertEqual(read.date, date)
        XCTAssertEqual(read.addresses("From").first?.name, "Smith, Anna")
        XCTAssertEqual(read.addresses("To").compactMap(\.address), ["joerg@example.com", "b@example.com"])
        XCTAssertEqual(read.addresses("To").first?.name, "J\u{F6}rg M\u{FC}ller")
        XCTAssertEqual(read.textBody, text.replacingOccurrences(of: "\n", with: "\r\n"))
        XCTAssertEqual(read.htmlBody, html)
        XCTAssertEqual(read.part(contentId: "logo@example")?.decodedBody, image)
        let csv = try XCTUnwrap(read.allParts.first { $0.contentType.mimeType == "text/csv" })
        XCTAssertEqual(csv.filename, "Übersicht \"neu\".csv")
        XCTAssertEqual(csv.decodedBody, Data("a;b".utf8))
        XCTAssertEqual(read.allParts.compactMap { $0.embeddedMessage?.subject }, ["Attached one"])
    }

    func testSinglePart() {
        let data = MimePart(mixed: [.text("Hello\rthere\n")]).messageData()
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nHello\r\nthere\r\n")
        XCTAssertEqual(MimeEntity(data: MimePart.text("").messageData()).textBody, "")
        XCTAssertEqual(MimeEntity(data: MimePart.text("日本語のテキスト").messageData()).textBody, "日本語のテキスト")
        let long = String(repeating: "x", count: 5000)
        XCTAssertEqual(MimeEntity(data: MimePart.text(long).messageData()).textBody, long)
    }

    /// A signed entity is written as it is, after the message's own fields.
    func testEntity() {
        let signed = Data("Content-Type: text/plain\r\nX-Kept: as \r\n is\r\n\r\nSigned\n text".utf8)
        let part = MimePart(contentType: .defaultType, headers: [MimeHeader(name: "Subject", text: "S")], content: .entity(signed))
        XCTAssertEqual(part.messageData(), Data("Subject: S\r\nMIME-Version: 1.0\r\n".utf8) + signed)
    }

    func testBoundaryIsNotInAPart() {
        let parts = [MimePart.text("--=_Part_1_=\n--=_Part_2_=--"), .text("Second")]
        let read = MimeEntity(data: MimePart(mixed: parts).messageData())
        XCTAssertEqual(read.contentType.boundary, "=_Part_3_=")
        XCTAssertEqual(read.parts.compactMap(\.text), ["--=_Part_1_=\r\n--=_Part_2_=--", "Second"])
    }

    func testHeaderValues() {
        func line(_ rawValue: String) -> String {
            return String(decoding: MimeHeader(name: "X", rawValue: rawValue).line, as: UTF8.self)
        }
        XCTAssertEqual(line("one"), "X: one\r\n")
        XCTAssertEqual(line("one\r\n\ttwo\n three"), "X: one\r\n\ttwo\r\n three\r\n", "A folded value keeps its lines.")
        XCTAssertEqual(line("one\r\nBcc: someone@example.com"), "X: one Bcc: someone@example.com\r\n", "A value can't add a field.")
        XCTAssertEqual(MimeHeader(name: "Subject", text: "a\r\nBcc: x").value, "a\r\nBcc: x")
        XCTAssertFalse(MimeHeader(name: "Subject", text: "a\r\nBcc: x").rawValue.contains("\n"))
        for text in ["", "plain", "two  spaces", " leading", "=?UTF-8?Q?not_encoded?=", String(repeating: "\u{1F600}é", count: 60)] {
            let read = MimeEntity(data: Data("Subject: ".utf8) + MimeHeader(name: "Subject", text: text).line.dropFirst(9) + Data("\r\n".utf8))
            XCTAssertEqual(read.header("Subject"), text)
        }
        XCTAssertEqual(MailAddress(name: "A \"B\" C", address: "a@example.com").headerValue, #""A \"B\" C" <a@example.com>"#)
        XCTAssertEqual(MailAddress(name: nil, address: "a@example.com>\r\nBcc: <b@example.com").headerValue, "a@example.comBcc:b@example.com")
        XCTAssertEqual(MimeHeader(name: "Date", date: Date(timeIntervalSince1970: 0)).rawValue, "Thu, 01 Jan 1970 00:00:00 +0000")
    }

    func testQuotedPrintable() {
        for text in ["a = b", "tab\t\r\nspace \r\n", String(repeating: "é", count: 100), "\r\n\r\n", "lone \r and \n"] {
            let encoded = TransferEncoding.encodeQuotedPrintable(Data(text.utf8))
            XCTAssertEqual(String(decoding: TransferEncoding.decodeQuotedPrintable(Array(encoded)), as: UTF8.self), text)
            XCTAssertTrue(String(decoding: encoded, as: UTF8.self).components(separatedBy: "\r\n").allSatisfy { $0.count <= 76 })
        }
    }
}

private extension MimePart {
    func withHeaders(_ headers: [MimeHeader]) -> MimePart {
        var part = self
        part.headers = headers
        return part
    }
}
