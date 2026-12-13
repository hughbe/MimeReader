//
//  CmsTests.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation
import MimeReader
import XCTest

/// The opaque-signed test files were made with OpenSSL and a throwaway self-signed certificate, from `signedContent` below.
final class CmsTests: XCTestCase {
    private func resource(_ name: String, _ fileExtension: String) throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: fileExtension))
        return try Data(contentsOf: url)
    }

    private let signedContent = [
        "Content-Type: multipart/related; boundary=\"rel\"; type=\"text/html\"",
        "",
        "--rel",
        "Content-Type: text/html; charset=utf-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "<p>Opaque-signed caf=C3=A9 <img src=3D\"images/pixel.png\"></p>",
        "--rel",
        "Content-Type: image/png",
        "Content-Location: images/pixel.png",
        "Content-Transfer-Encoding: base64",
        "",
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        "--rel--",
        "",
    ].joined(separator: "\r\n")

    /// Joins byte arrays: one long `+` expression is too slow for Swift 5.9's type checker.
    private func join(_ parts: [UInt8]...) -> [UInt8] {
        return parts.flatMap { $0 }
    }

    private func checkSignedData(_ signedData: CmsSignedData, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(1, signedData.version, file: file, line: line)
        XCTAssertEqual(["2.16.840.1.101.3.4.2.1"], signedData.digestAlgorithms, file: file, line: line)
        XCTAssertEqual("1.2.840.113549.1.7.1", signedData.contentType, file: file, line: line)
        XCTAssertEqual(Data(signedContent.utf8), signedData.content, file: file, line: line)
        XCTAssertEqual(1, signedData.certificates.count, file: file, line: line)
        XCTAssertEqual(0x30, signedData.certificates.first?.first, file: file, line: line)
        XCTAssertEqual(1, signedData.signers.count, file: file, line: line)
        let signer = signedData.signers.first
        XCTAssertEqual(1, signer?.version, file: file, line: line)
        XCTAssertEqual("2.16.840.1.101.3.4.2.1", signer?.digestAlgorithm, file: file, line: line)
        XCTAssertEqual("1.2.840.113549.1.1.1", signer?.signatureAlgorithm, file: file, line: line)
        // RSA 2048: a 256-byte signature.
        XCTAssertEqual(256, signer?.signature.count, file: file, line: line)
        XCTAssertEqual(0x30, signer?.signerIdentifier.first, file: file, line: line)
    }

    private func checkContent(_ content: MimeEntity?, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual("<p>Opaque-signed café <img src=\"images/pixel.png\"></p>", content?.htmlBody, file: file, line: line)
        let image = content?.part(url: "images/pixel.png")
        XCTAssertEqual("image/png", image?.contentType.mimeType, file: file, line: line)
        XCTAssertEqual(Data([0x89, 0x50, 0x4E, 0x47]), image?.decodedBody.prefix(4), file: file, line: line)
    }

    func testDefiniteLengths() throws {
        let data = try resource("opaque-signed", "p7m")
        let info = try XCTUnwrap(CmsContentInfo(data: data))
        XCTAssertEqual("1.2.840.113549.1.7.2", info.contentType)
        XCTAssertEqual(.signedData, info.kind)
        checkSignedData(try XCTUnwrap(info.signedData))

        let opaque = try XCTUnwrap(MimeOpaqueSigned(cms: data))
        checkContent(opaque.content)
    }

    func testIndefiniteLengths() throws {
        // Streamed: indefinite lengths throughout, and the content as a constructed OCTET STRING.
        let data = try resource("opaque-signed-streamed", "p7m")
        XCTAssertEqual(Data([0x30, 0x80]), data.prefix(2))
        let info = try XCTUnwrap(CmsContentInfo(data: data))
        checkSignedData(try XCTUnwrap(info.signedData))
        checkContent(MimeOpaqueSigned(cms: data)?.content)
    }

    func testOpaqueSignedMessage() throws {
        let message = MimeEntity(data: try resource("opaque-signed", "eml"))
        XCTAssertEqual([], message.allIssues)
        XCTAssertEqual("Opaque-signed test", message.subject)
        XCTAssertEqual("application/x-pkcs7-mime", message.contentType.mimeType)
        XCTAssertEqual("signed-data", message.contentType["smime-type"])
        XCTAssertNil(message.signed)

        let opaque = try XCTUnwrap(message.opaqueSigned)
        checkSignedData(opaque.signedData)
        checkContent(opaque.content)
        XCTAssertEqual(try resource("opaque-signed", "p7m"), message.decodedBody)
    }

    func testConstructedContentInPieces() throws {
        // A SignedData whose content is a constructed OCTET STRING in three pieces, one of them itself constructed, with
        // indefinite lengths: as BER allows and streaming writers produce.
        let oidData: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]
        let oidSignedData: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]
        let sha256: [UInt8] = [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        let pieces = join([0x24, 0x80],
                          [0x04, 0x03], Array("Sub".utf8),
                          [0x24, 0x80, 0x04, 0x05], Array("ject:".utf8), [0x00, 0x00],
                          [0x04, 0x08], Array(" x\r\n\r\nhi".utf8),
                          [0x00, 0x00])
        let encapsulated = join([0x30, 0x80], oidData, [0xA0, 0x80], pieces, [0x00, 0x00, 0x00, 0x00])
        let signedData = join([0x30, 0x80, 0x02, 0x01, 0x03, 0x31, 0x0D], sha256, encapsulated, [0x31, 0x00, 0x00, 0x00])
        let cms = Data(join([0x30, 0x80], oidSignedData, [0xA0, 0x80], signedData, [0x00, 0x00, 0x00, 0x00]))

        let parsed = try XCTUnwrap(CmsContentInfo(data: cms)?.signedData)
        XCTAssertEqual(3, parsed.version)
        XCTAssertEqual(["2.16.840.1.101.3.4.2.1"], parsed.digestAlgorithms)
        XCTAssertEqual(Data("Subject: x\r\n\r\nhi".utf8), parsed.content)
        XCTAssertEqual([], parsed.certificates)
        XCTAssertEqual(0, parsed.signers.count)
        XCTAssertEqual("x", MimeOpaqueSigned(cms: cms)?.content?.subject)
        XCTAssertEqual("hi", MimeOpaqueSigned(cms: cms)?.content?.text)

        // Detached: no eContent.
        let detachedEncapsulated = join([0x30, 0x0B], oidData)
        let detachedLength = UInt8(3 + 2 + sha256.count + detachedEncapsulated.count + 2)
        let detachedSignedData = join([0x30, detachedLength, 0x02, 0x01, 0x01, 0x31, 0x0D], sha256, detachedEncapsulated, [0x31, 0x00])
        let detachedInfoLength = UInt8(oidSignedData.count + 2 + detachedSignedData.count)
        let detached = Data(join([0x30, detachedInfoLength], oidSignedData, [0xA0, UInt8(detachedSignedData.count)], detachedSignedData))
        let detachedParsed = try XCTUnwrap(CmsContentInfo(data: detached)?.signedData)
        XCTAssertNil(detachedParsed.content)
        XCTAssertNotNil(MimeOpaqueSigned(cms: detached))
        XCTAssertNil(MimeOpaqueSigned(cms: detached)?.content)
    }

    func testContentTypes() {
        func kind(_ oid: [UInt8]) -> CmsContentInfo.Kind? {
            return CmsContentInfo(data: Data([0x30, UInt8(2 + oid.count), 0x06, UInt8(oid.count)] + oid))?.kind
        }

        XCTAssertEqual(.data, kind([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]))
        XCTAssertEqual(.envelopedData, kind([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03]))
        XCTAssertEqual(.authEnvelopedData, kind([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17]))
        XCTAssertEqual(.compressedData, kind([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x09]))
        XCTAssertEqual(.other, kind([0x2B, 0x06, 0x01]))
        XCTAssertEqual("1.3.6.1", CmsContentInfo(data: Data([0x30, 0x05, 0x06, 0x03, 0x2B, 0x06, 0x01]))?.contentType)
        // [X.690] 8.19.4 The first subidentifier holds two arcs, and can be more than one octet.
        XCTAssertEqual("2.999.3", CmsContentInfo(data: Data([0x30, 0x05, 0x06, 0x03, 0x88, 0x37, 0x03]))?.contentType)
        // Long-form length.
        XCTAssertEqual(.signedData, CmsContentInfo(data: Data([0x30, 0x81, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]))?.kind)
        // A SignedData with no readable content is not opaque-signed.
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]))?.signedData)
    }

    func testDamagedData() throws {
        XCTAssertNil(CmsContentInfo(data: Data()))
        XCTAssertNil(CmsContentInfo(data: Data("MIME-Version: 1.0".utf8)))
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF])))
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9])))
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x80, 0x06, 0x01, 0x2A])))
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x02, 0x06, 0x00])))
        XCTAssertNil(CmsContentInfo(data: Data([0x30, 0x03, 0x06, 0x01, 0x80])))
        // A primitive element with an indefinite length.
        XCTAssertNil(CmsContentInfo(data: Data([0x04, 0x80, 0x00, 0x00])))
        // Deep nesting stops.
        XCTAssertNil(CmsContentInfo(data: Data(Array(repeating: [UInt8]([0x30, 0x80]), count: 10_000).flatMap { $0 })))

        // Every truncation and every single-byte change of a real file is read without crashing.
        let data = [UInt8](try resource("opaque-signed-streamed", "p7m"))
        for length in 0..<data.count {
            _ = MimeOpaqueSigned(cms: Data(data[0..<length]))?.content?.htmlBody
        }
        for index in stride(from: 0, to: data.count, by: 3) {
            var changed = data
            changed[index] ^= 0xFF
            _ = MimeOpaqueSigned(cms: Data(changed))?.content?.htmlBody
        }
    }
}
