//
//  SignedMessageTests.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation
import MimeReader
import XCTest

/// Real signed messages, as Outlook keeps them in a .msg file's multipart/signed attachment.
final class SignedMessageTests: XCTestCase {
    private func message(_ name: String) throws -> MimeEntity {
        // Not Bundle.module.url(forResource:withExtension:subdirectory:), which crashes in Foundation on Linux with Swift 5.9
        // ("Constant strings cannot be deallocated").
        let url = try XCTUnwrap(Bundle.module.resourceURL).appendingPathComponent("Resources").appendingPathComponent(name + ".eml")
        return MimeEntity(data: try Data(contentsOf: url))
    }

    /// [RFC 8551] S/MIME clear-signed: the content is multipart/mixed, with text, HTML, an inline image and a PDF.
    func testSMimeSigned() throws {
        let message = try message("smime-signed")
        XCTAssertEqual([], message.allIssues)
        XCTAssertEqual("multipart/signed", message.contentType.mimeType)
        // The preamble keeps its last line's line break: only the one directly before the delimiter belongs to the delimiter.
        XCTAssertEqual("This is a cryptographically signed message in MIME format.\r\n", message.preamble.map { String(decoding: $0, as: UTF8.self) })

        let signed = try XCTUnwrap(message.signed)
        XCTAssertEqual("application/pkcs7-signature", signed.protocol)
        XCTAssertEqual("sha-512", signed.micalg)
        XCTAssertEqual("multipart/mixed", signed.content.contentType.mimeType)
        XCTAssertEqual("application/pkcs7-signature", signed.signature.contentType.mimeType)
        XCTAssertEqual("smime.p7s", signed.signature.filename)
        // A DER SEQUENCE: the CMS SignedData.
        XCTAssertEqual(2666, signed.signature.decodedBody.count)
        XCTAssertEqual(0x30, signed.signature.decodedBody.first)
        // The signed bytes are the content part exactly, from its first header to the line break before the next delimiter.
        XCTAssertEqual(51452, signed.signedData.count)
        XCTAssertTrue(signed.signedData.starts(with: Data("Content-Type: multipart/mixed;\r\n boundary=".utf8)))
        XCTAssertTrue(String(decoding: signed.signedData, as: UTF8.self).hasSuffix("\r\n--------------E837539CF4AE433766C0B6DA--\r\n"))

        // quoted-printable with a soft-wrapped line ending in "=20".
        XCTAssertEqual("This is an encrypted message, with one embedded image and one dummy \r\nattachment.\r\n\r\nFor testing purposes in the Simple Java Mail project.\r\n\r\n",
                       message.textBody)
        let html = try XCTUnwrap(message.htmlBody)
        XCTAssertTrue(html.contains("<img src=\"cid:part1.6C435E18.EC121991@bennybottema.com\""))

        // The inline image the HTML refers to.
        let image = try XCTUnwrap(message.part(contentId: "cid:part1.6C435E18.EC121991@bennybottema.com"))
        XCTAssertEqual("image/png", image.contentType.mimeType)
        XCTAssertEqual("module_architecture.png", image.filename)
        XCTAssertFalse(image.isAttachment)
        XCTAssertEqual(27808, image.decodedBody.count)
        XCTAssertEqual(Data([0x89, 0x50, 0x4E, 0x47]), image.decodedBody.prefix(4))

        XCTAssertEqual(["module_architecture.png", "03-07-2005 errata SharnErrata.pdf"], message.attachments.map { $0.filename })
        let pdf = message.attachments[1]
        XCTAssertTrue(pdf.isAttachment)
        XCTAssertEqual(Data("%PDF".utf8), pdf.decodedBody.prefix(4))
    }

    /// [RFC 3156] PGP/MIME signed: plain text and an ASCII-armored signature.
    func testPgpSigned() throws {
        let message = try message("pgp-signed")
        XCTAssertEqual([], message.allIssues)
        let signed = try XCTUnwrap(message.signed)
        XCTAssertEqual("application/pgp-signature", signed.protocol)
        XCTAssertEqual("pgp-sha1", signed.micalg)
        XCTAssertEqual("This is yet another test.\r\n-- \r\nMatijs van Zuijlen\t\t\t\t\thttp://www.matijs.net/\r\n", message.textBody)
        XCTAssertNil(message.htmlBody)
        XCTAssertEqual([], message.attachments.map { $0.filename })
        XCTAssertTrue(signed.signature.text?.hasPrefix("-----BEGIN PGP SIGNATURE-----\r\n") ?? false)
        XCTAssertEqual("signature.asc", signed.signature.filename)

        let signedText = String(decoding: signed.signedData, as: UTF8.self)
        XCTAssertTrue(signedText.hasPrefix("Content-Type: text/plain; charset=us-ascii\r\n"))
        XCTAssertTrue(signedText.hasSuffix("http://www.matijs.net/\r\n"))
    }
}
