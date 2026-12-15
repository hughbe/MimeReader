//
//  MimeEntityTests.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import CodePages
import Foundation
@testable import MimeReader
import XCTest

final class MimeEntityTests: XCTestCase {
    /// Lines joined with CR LF, as MIME requires.
    private func mime(_ lines: [String], lineEnding: String = "\r\n") -> MimeEntity {
        return MimeEntity(data: Data(lines.joined(separator: lineEnding).utf8))
    }

    // MARK: - [RFC 5322] Headers

    func testHeaders() {
        let message = mime([
            "Subject: Hello",
            "X-Folded: first",
            " second",
            "\tthird",
            "Subject : obsolete space before the colon",
            "",
            "body",
        ])
        XCTAssertEqual(["Subject", "X-Folded", "Subject"], message.headers.map { $0.name })
        XCTAssertEqual("Hello", message.subject)
        XCTAssertEqual("first second\tthird", message.header("x-folded"))
        XCTAssertEqual(["Hello", "obsolete space before the colon"], message.headers(named: "SUBJECT").map { $0.value })
        XCTAssertEqual("body", message.text)
        XCTAssertEqual(message.bodyRange, (message.sourceRange.upperBound - 4)..<message.sourceRange.upperBound)
        XCTAssertEqual([], message.issues)
    }

    func testMalformedHeaderLineStartsTheBody() {
        let message = mime(["Subject: Hi", "this is not a header", "more"])
        XCTAssertEqual(["Subject"], message.headers.map { $0.name })
        XCTAssertEqual("this is not a header\r\nmore", message.text)
        XCTAssertEqual([.malformedHeaderLine(offset: 13)], message.issues)
    }

    func testNoBlankLineIsAllHeaders() {
        let message = mime(["Subject: Hi", "To: a@b.c"])
        XCTAssertEqual(2, message.headers.count)
        XCTAssertEqual("", message.text)
    }

    func testMboxFromLine() {
        let message = mime(["From someone@example.com Sat Jan  3 01:05:34 1996", "Subject: Hi", "", "x"])
        XCTAssertEqual(["Subject"], message.headers.map { $0.name })
        XCTAssertEqual([], message.issues)
    }

    func testEightBitHeaders() {
        // [RFC 6532] UTF-8, and Windows-1252 from older writers.
        XCTAssertEqual("Grüße", MimeEntity(bytes: Array("Subject: Grüße\r\n\r\n".utf8)).subject)
        XCTAssertEqual("caf\u{E9} \u{201C}x\u{201D}", MimeEntity(bytes: Array("Subject: caf".utf8) + [0xE9, 0x20, 0x93, 0x78, 0x94] + Array("\r\n\r\n".utf8)).subject)
    }

    // MARK: - [RFC 2047] Encoded words

    func testEncodedWords() {
        XCTAssertEqual("Grüße", EncodedWords.decode("=?UTF-8?B?R3LDvMOfZQ==?="))
        XCTAssertEqual("Grüße", EncodedWords.decode("=?utf-8?q?Gr=C3=BC=C3=9Fe?="))
        XCTAssertEqual("caf\u{E9} au lait", EncodedWords.decode("=?ISO-8859-1?Q?caf=E9_au_lait?="))
        // Whitespace between encoded words is removed; between an encoded word and text it is kept.
        XCTAssertEqual("ab c", EncodedWords.decode("=?utf-8?q?a?= \r\n =?utf-8?q?b?= c"))
        // A UTF-8 character split across two words.
        XCTAssertEqual("ü", EncodedWords.decode("=?UTF-8?B?ww==?= =?UTF-8?B?vA==?="))
        XCTAssertEqual("ü", EncodedWords.decode("=?UTF-8?Q?=C3?= =?UTF-8?Q?=BC?="))
        // An RFC 2231 language suffix on the charset.
        XCTAssertEqual("x", EncodedWords.decode("=?US-ASCII*EN?Q?x?="))
        // Not encoded words: left as they are.
        XCTAssertEqual("=?utf-8?x?abc?=", EncodedWords.decode("=?utf-8?x?abc?="))
        XCTAssertEqual("=?utf-8?q?a b?=", EncodedWords.decode("=?utf-8?q?a b?="))
        XCTAssertEqual("a =? b", EncodedWords.decode("a =? b"))
        XCTAssertEqual("=?utf-8?q?unclosed", EncodedWords.decode("=?utf-8?q?unclosed"))
    }

    // MARK: - [RFC 2045] [RFC 2231] [RFC 2183] Content-Type and Content-Disposition

    func testContentType() throws {
        let type = try XCTUnwrap(MimeContentType(headerValue: "Text / HTML (comment); Charset = \"utf-8\" ; format=flowed; empty;"))
        XCTAssertEqual("text/html", type.mimeType)
        XCTAssertEqual("utf-8", type.charset)
        XCTAssertEqual("flowed", type["FORMAT"])
        XCTAssertNil(MimeContentType(headerValue: "text"))
        XCTAssertNil(MimeContentType(headerValue: "/plain"))
        XCTAssertEqual("a\"b\\c", MimeContentType(headerValue: "x/y; p=\"a\\\"b\\\\c\"")?["p"])

        let message = mime(["Content-Type: nonsense", "", "x"])
        XCTAssertEqual(.defaultType, message.contentType)
        XCTAssertEqual([.invalidContentType("nonsense")], message.issues)
        XCTAssertEqual("text/plain", mime(["Subject: x", "", "y"]).contentType.mimeType)
    }

    func testExtendedParameters() throws {
        // [RFC 2231] 3, 4 and 5: continuations, charset and %-escapes.
        let disposition = try XCTUnwrap(MimeContentDisposition(headerValue:
            "Attachment; filename*0*=utf-8'en'Gr%C3%BC; filename*1*=%C3%9Fe; filename*2=\" .txt\"; filename=fallback.txt"))
        XCTAssertTrue(disposition.isAttachment)
        XCTAssertEqual("Grüße .txt", disposition.filename)
        XCTAssertEqual("na\u{EF}ve.txt", MimeContentDisposition(headerValue: "inline; filename*=iso-8859-1''na%EFve.txt")?.filename)
        // Sections out of order.
        XCTAssertEqual("abc", MimeContentType(headerValue: "x/y; name*1=b; name*0=a; name*2=c")?["name"])
        // [RFC 2047] encoded words in a parameter, which the RFC forbids but Outlook and Gmail write.
        XCTAssertEqual("Grüße.pdf", MimeContentType(headerValue: "application/pdf; name=\"=?UTF-8?B?R3LDvMOfZS5wZGY=?=\"")?["name"])
        // An unquoted value with spaces.
        XCTAssertEqual("My File.pdf", MimeContentDisposition(headerValue: "attachment; filename=My File.pdf ")?.filename)
    }

    func testFilenameAndAttachment() {
        let named = mime(["Content-Type: application/pdf; name=a.pdf", "", ""])
        XCTAssertEqual("a.pdf", named.filename)
        XCTAssertTrue(named.isAttachment)
        let inline = mime(["Content-Type: image/png; name=a.png", "Content-Disposition: inline; filename=b.png", "", ""])
        XCTAssertEqual("b.png", inline.filename)
        XCTAssertFalse(inline.isAttachment)
        XCTAssertFalse(mime(["Content-Type: text/plain", "", ""]).isAttachment)
    }

    // MARK: - [RFC 2045] 6 Content-Transfer-Encoding

    func testQuotedPrintable() {
        func decode(_ text: String) -> String {
            return String(decoding: TransferEncoding.decodeQuotedPrintable(Array(text.utf8)), as: UTF8.self)
        }

        XCTAssertEqual("caf\u{E9}", CodePages.decodeLeniently(TransferEncoding.decodeQuotedPrintable(Array("caf=E9".utf8)), charset: "iso-8859-1"))
        XCTAssertEqual("soft break", decode("soft =\r\nbreak"))
        XCTAssertEqual("soft break", decode("soft =  \r\nbreak"))
        XCTAssertEqual("soft break", decode("soft =\nbreak"))
        // Literal trailing whitespace goes; encoded whitespace stays.
        XCTAssertEqual("a\r\nb\r\n", decode("a  \t\r\nb \r\n"))
        XCTAssertEqual("a \r\nb", decode("a=20\r\nb"))
        XCTAssertEqual("a", decode("a   "))
        // Lowercase hex, and "=" that starts no escape, are kept.
        XCTAssertEqual("\u{FF}", CodePages.decodeLeniently(TransferEncoding.decodeQuotedPrintable(Array("=ff".utf8)), charset: "iso-8859-1"))
        XCTAssertEqual("a=zz", decode("a=zz="), "A final \"=\" is a soft line break at the end of the last line.")
        XCTAssertEqual("=4", decode("=4"))
    }

    func testBase64() {
        func decode(_ text: String) -> String {
            return String(decoding: TransferEncoding.decodeBase64(Array(text.utf8)), as: UTF8.self)
        }

        XCTAssertEqual("hello world", decode("aGVsbG8g\r\nd29ybGQ="))
        XCTAssertEqual("hello world", decode("aGVsbG8gd29ybGQ"))
        XCTAssertEqual("hello world", decode("aGVs bG8g*d29y\tbGQ=="))
        XCTAssertEqual("ab", decode("YWI"))
        XCTAssertEqual("a", decode("YQ"))
        XCTAssertEqual("", decode("Y"))
        XCTAssertEqual("", decode(""))
    }

    func testDecodedBody() {
        let base64 = mime(["Content-Transfer-Encoding: BASE64", "", "aGk="])
        XCTAssertEqual("base64", base64.contentTransferEncoding)
        XCTAssertEqual(Data("hi".utf8), base64.decodedBody)
        XCTAssertEqual(Data("aGk=".utf8), base64.body)
        XCTAssertEqual(Data("hi".utf8), mime(["Content-Transfer-Encoding: 8bit", "", "hi"]).decodedBody)
    }

    // MARK: - Charsets

    func testCharsets() {
        func text(_ charset: String, _ bytes: [UInt8]) -> String? {
            return MimeEntity(bytes: Array("Content-Type: text/plain; charset=\(charset)\r\n\r\n".utf8) + bytes).text
        }

        XCTAssertEqual("\u{201C}\u{20AC}\u{201D}", text("iso-8859-1", [0x93, 0x80, 0x94]))
        XCTAssertEqual("\u{201C}\u{20AC}\u{201D}", text("us-ascii", [0x93, 0x80, 0x94]))
        XCTAssertEqual("\u{439}", text("windows-1251", [0xE9]))
        XCTAssertEqual("é", text("\"UTF-8\"", [0xC3, 0xA9]))
        // Not valid in its charset: UTF-8, then Windows-1252.
        XCTAssertEqual("é", text("x-unknown", [0xC3, 0xA9]))
        XCTAssertEqual("\u{E9}", text("utf-8", [0xE9]))
        XCTAssertEqual("hi", text("utf-16le", [0x68, 0x00, 0x69, 0x00]))
    }

    /// Charsets that Foundation decodes few of on Linux: CodePages must give the same text on every platform.
    func testCharsetsOnEveryPlatform() {
        func text(_ charset: String, _ bytes: [UInt8]) -> String? {
            return MimeEntity(bytes: Array("Content-Type: text/plain; charset=\(charset)\r\n\r\n".utf8) + bytes).text
        }

        XCTAssertEqual("\u{439}", text("cp1251", [0xE9]))
        XCTAssertEqual("\u{3B1}", text("windows-1253", [0xE1]))
        XCTAssertEqual("\u{15F}", text("WINDOWS-1254", [0xFE]))
        XCTAssertEqual("\u{105}", text("iso-8859-2", [0xB1]))
        XCTAssertEqual("\u{105}", text("latin2", [0xB1]))
        XCTAssertEqual("\u{41F}", text("koi8-r", [0xF0]))
        XCTAssertEqual("\u{65E5}\u{672C}", text("shift_jis", [0x93, 0xFA, 0x96, 0x7B]))
        XCTAssertEqual("\u{65E5}\u{672C}", text("x-sjis", [0x93, 0xFA, 0x96, 0x7B]))
        XCTAssertEqual("\u{65E5}\u{672C}", text("euc-jp", [0xC6, 0xFC, 0xCB, 0xDC]))
        XCTAssertEqual("\u{65E5}\u{672C}", text("iso-2022-jp", [0x1B, 0x24, 0x42, 0x46, 0x7C, 0x4B, 0x5C, 0x1B, 0x28, 0x42]))
        XCTAssertEqual("caf\u{E9}", text("macintosh", [0x63, 0x61, 0x66, 0x8E]))
        // Not valid in its charset: a lone Shift_JIS lead byte is read as Windows-1252.
        XCTAssertEqual("\u{201C}", text("shift_jis", [0x93]))
    }

    // MARK: - [RFC 2046] 5.1 Multipart

    func testMultipart() throws {
        let message = mime([
            "Content-Type: multipart/mixed; boundary=\"outer\"",
            "",
            "preamble",
            "--outer",
            "Content-Type: multipart/alternative; boundary=outer-inner",
            "",
            "--outer-inner",
            "",
            "plain",
            "--outer-inner",
            "Content-Type: text/html",
            "",
            "<p>html</p>",
            "--outer-inner--",
            "--outer \t",
            "Content-Type: text/plain; name=notes.txt",
            "Content-Disposition: attachment",
            "",
            "attached",
            "--outer-not-a-delimiter",
            "",
            "--outer--",
            "epilogue",
        ])
        XCTAssertEqual([], message.allIssues)
        XCTAssertEqual("preamble", message.preamble.map { String(decoding: $0, as: UTF8.self) })
        XCTAssertEqual("epilogue", message.epilogue.map { String(decoding: $0, as: UTF8.self) })
        XCTAssertEqual(2, message.parts.count)
        XCTAssertEqual(["multipart/alternative", "text/plain"], message.parts.map { $0.contentType.mimeType })
        XCTAssertEqual(2, message.parts[0].parts.count)
        XCTAssertEqual("plain", message.textBody)
        XCTAssertEqual("<p>html</p>", message.htmlBody)
        XCTAssertEqual("attached\r\n--outer-not-a-delimiter\r\n", message.parts[1].text)
        XCTAssertEqual(["notes.txt"], message.attachments.map { $0.filename })
        XCTAssertEqual(5, message.allParts.count)
        // Each part's source is its own bytes.
        XCTAssertEqual("\r\nplain", String(decoding: message.parts[0].parts[0].source, as: UTF8.self))
    }

    func testMultipartWithLineFeeds() {
        let message = mime(["Content-Type: multipart/mixed; boundary=b", "", "--b", "", "one", "--b", "", "two", "--b--"], lineEnding: "\n")
        XCTAssertEqual(["one", "two"], message.parts.map { $0.text })
        XCTAssertEqual([], message.allIssues)
    }

    func testDamagedMultipart() {
        let unclosed = mime(["Content-Type: multipart/mixed; boundary=b", "", "--b", "", "one", "--b", "", "two"])
        XCTAssertEqual(["one", "two"], unclosed.parts.map { $0.text })
        XCTAssertEqual([.missingCloseDelimiter(boundary: "b")], unclosed.issues)
        XCTAssertNil(unclosed.epilogue)

        let noParts = mime(["Content-Type: multipart/mixed; boundary=b", "", "text"])
        XCTAssertEqual([], noParts.parts.map { $0.text })
        XCTAssertEqual([.noParts(boundary: "b")], noParts.issues)
        XCTAssertNil(noParts.text)

        let noBoundary = mime(["Content-Type: multipart/mixed", "", "text"])
        XCTAssertEqual([.missingBoundary], noBoundary.issues)
        XCTAssertNil(noBoundary.textBody)

        // An empty part.
        XCTAssertEqual([""], mime(["Content-Type: multipart/mixed; boundary=b", "", "--b", "--b--"]).parts.map { $0.text })
    }

    func testDeepNestingIsCut() {
        var lines = [String]()
        for depth in 0..<100 {
            lines += ["Content-Type: multipart/mixed; boundary=b\(depth)", "", "--b\(depth)"]
        }
        lines += ["", "deep"]
        let message = mime(lines)
        XCTAssertEqual([.nestingTooDeep], message.allIssues.filter { $0 == .nestingTooDeep })
        XCTAssertEqual(65, message.allParts.count)
    }

    func testDigestPartsAreMessages() {
        let digest = mime(["Content-Type: multipart/digest; boundary=b", "", "--b", "", "Subject: inner", "", "hi", "--b--"])
        XCTAssertEqual("message/rfc822", digest.parts[0].contentType.mimeType)
        XCTAssertEqual("inner", digest.parts[0].embeddedMessage?.subject)
        XCTAssertEqual("hi", digest.parts[0].embeddedMessage?.text)
    }

    func testEmbeddedMessage() {
        let message = mime([
            "Content-Type: multipart/mixed; boundary=b",
            "",
            "--b",
            "Content-Type: message/rfc822",
            "Content-Transfer-Encoding: base64",
            "",
            Data("Subject: forwarded\r\n\r\nhello".utf8).base64EncodedString(),
            "--b--",
        ])
        let embedded = message.parts[0].embeddedMessage
        XCTAssertEqual("forwarded", embedded?.subject)
        XCTAssertEqual("hello", embedded?.textBody)
        // An embedded message is an attachment, and is not searched for the outer message's bodies.
        XCTAssertNil(message.textBody)
        XCTAssertEqual(["message/rfc822"], message.attachments.map { $0.contentType.mimeType })
        XCTAssertNil(mime(["", "x"]).embeddedMessage)
    }

    // MARK: - [RFC 2392] Content-ID

    func testContentId() {
        let message = mime([
            "Content-Type: multipart/related; boundary=b",
            "",
            "--b",
            "Content-ID: <Image%1@Example.com>",
            "",
            "one",
            "--b",
            "Content-ID: <other@example.com>",
            "",
            "two",
            "--b--",
        ])
        XCTAssertEqual("Image%1@Example.com", message.parts[0].contentId)
        XCTAssertEqual("one", message.part(contentId: "cid:Image%251@Example.com")?.text)
        XCTAssertEqual("one", message.part(contentId: "<Image%1@Example.com>")?.text)
        XCTAssertEqual("one", message.part(contentId: "CID:image%251@example.com")?.text)
        XCTAssertEqual("two", message.part(contentId: "other@example.com")?.text)
        XCTAssertNil(message.part(contentId: "cid:missing"))
    }

    // MARK: - [RFC 5322] 3.3 Dates

    func testDates() {
        func date(_ value: String) -> TimeInterval? {
            return MimeDate.parse(value)?.timeIntervalSince1970
        }

        XCTAssertEqual(820_631_134, date("Sat, 3 Jan 1996 01:05:34 +0000"))
        XCTAssertEqual(820_631_134, date("Wed, 03 Jan 1996 02:05:34 +0100"))
        XCTAssertEqual(820_631_134, date("2 Jan 96 17:05:34 PST"))
        XCTAssertEqual(820_631_134, date("Wed, 3 Jan 1996 01:05:34 GMT (comment)"))
        XCTAssertEqual(820_631_100, date("3 Jan 1996 01:05 +0000"))
        XCTAssertEqual(820_631_134, date("Jan 3 1996 01:05:34 +0000"))
        XCTAssertEqual(820_631_134, date("3 January 1996 01:05:34"))
        XCTAssertEqual(1_104_537_600, date("1 Jan 05 00:00:00 +0000"))
        XCTAssertNil(date("yesterday"))
        XCTAssertNil(date("32 Jan 1996 01:05:34 +0000"))
        XCTAssertNil(date("3 Jan 1996 25:05:34 +0000"))
        XCTAssertNil(date("3 Jan 1996 01:05:34 +01"))
        XCTAssertEqual(820_631_134, mime(["Date: Wed, 3 Jan 1996 01:05:34 +0000", "", ""]).date?.timeIntervalSince1970)
        XCTAssertEqual("abc@example.com", mime(["Message-ID: <abc@example.com>", "", ""]).messageId)
    }

    // MARK: - Damaged input

    func testEmptyAndOddInput() {
        XCTAssertEqual(0, MimeEntity(bytes: []).headers.count)
        XCTAssertEqual("", MimeEntity(bytes: []).text)
        XCTAssertEqual("x", MimeEntity(bytes: Array("\r\nx".utf8)).text)
        XCTAssertEqual("x", MimeEntity(bytes: Array("\rx".utf8)).text)
        // A carriage return as the last byte, in the headers and on a close delimiter.
        XCTAssertEqual(["Subject"], MimeEntity(bytes: Array("Subject: x\r".utf8)).headers.map { $0.name })
        let unterminated = MimeEntity(bytes: Array("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\none\r\n--b--\r".utf8))
        XCTAssertEqual(["one"], unterminated.parts.map { $0.text })
        XCTAssertEqual(Data(), unterminated.epilogue)
        XCTAssertEqual([.malformedHeaderLine(offset: 0)], MimeEntity(bytes: Array(": no name\r\n\r\n".utf8)).issues)
        XCTAssertEqual([.malformedHeaderLine(offset: 0)], MimeEntity(bytes: Array(" leading space\r\n\r\n".utf8)).issues)
    }
}
