//
//  FuzzTests.swift
//
//
//  MimeReader reads damaged input rather than failing, so a damaged message must never crash or hang it. These tests
//  damage real and hand-made messages (multipart nesting, boundaries, transfer encodings, RFC 2047 and RFC 2231 encoded
//  text, attached messages, S/MIME and its CMS) and use the whole API on the result. Address lists and CMS are also
//  fuzzed on their own.
//
//  Each run is the same. The default takes a few seconds; set FUZZ_ITERATIONS for a long run, for example
//  FUZZ_ITERATIONS=100000 swift test --filter FuzzTests.
//

import Foundation
import MimeReader
import XCTest

final class FuzzTests: XCTestCase {
    /// SplitMix64: the same sequence on every platform, so a failure can be reproduced.
    struct Generator: RandomNumberGenerator {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    private static var iterations: Int {
        return ProcessInfo.processInfo.environment["FUZZ_ITERATIONS"].flatMap(Int.init) ?? 2_000
    }

    /// A message with most of what MIME has: nesting, both transfer encodings, encoded words, RFC 2231 parameters, an inline
    /// image, an attached message and a preamble and epilogue.
    private static let handMade = """
    From: =?UTF-8?Q?Jane_Do=C3=A9?= <jane@example.com>
    To: "Smith, Bob" <bob@example.org>, Team: a@example.org, b@example.org;
    Subject: =?UTF-8?B?U2V0dGxlbWVudCDigJMgZHJhZnQ=?=
    Date: Tue, 3 Mar 2020 09:14:58 +0000
    Message-ID: <a@example.com>
    MIME-Version: 1.0
    Content-Type: multipart/mixed; boundary="outer"

    Preamble.
    --outer
    Content-Type: multipart/related; boundary=rel; type="multipart/alternative"

    --rel
    Content-Type: multipart/alternative; boundary="alt"

    --alt
    Content-Type: text/plain; charset=iso-8859-1
    Content-Transfer-Encoding: quoted-printable

    Caf=E9 =
    soft break
    --alt
    Content-Type: text/html; charset="utf-8"
    Content-Transfer-Encoding: base64

    PGh0bWw+PGJvZHk+PGltZyBzcmM9ImNpZDppbWFnZUBleCI+PC9ib2R5PjwvaHRtbD4=
    --alt--
    --rel
    Content-Type: image/png
    Content-ID: <image@ex>
    Content-Location: images/logo.png
    Content-Transfer-Encoding: base64

    iVBORw0KGgo=
    --rel--
    --outer
    Content-Type: application/pdf
    Content-Disposition: attachment; filename*0*=UTF-8''Dra%C3%A9ft; filename*1=" terms.pdf"
    Content-Transfer-Encoding: base64

    JVBERi0xLjQK
    --outer
    Content-Type: message/rfc822

    From: accounts@example.com
    Subject: Invoice
    Content-Type: text/plain

    Invoice text.
    --outer--
    Epilogue.

    """.replacingOccurrences(of: "\n", with: "\r\n")

    /// Pieces of headers and bodies, joined at random.
    private static let tokens: [String] = [
        "\r\n", "\n", "\r\n\r\n", "Content-Type: ", "multipart/mixed; boundary=", "\"b\"", "b", "--b\r\n", "--b--\r\n", "--b",
        "text/plain; charset=", "utf-8", "x-unknown", "Content-Transfer-Encoding: ", "base64", "quoted-printable", "7bit",
        "=?UTF-8?Q?", "=?UTF-8?B?", "=?x?Q?", "?=", "=E9", "=\r\n", "=", "==", "QUJD", "AA=", "filename*0*=UTF-8''%C3", "filename*1=x",
        "filename*=''%ZZ", "; ", ";", "name=\"a\"", "message/rfc822", "Content-ID: <x>", "Content-Location: ../a", " ", "\t",
        "From: ", "a@b", "<", ">", "(", ")", "\"", ",", ":", "\\", "é", "\u{0}", "application/pkcs7-mime; smime-type=signed-data",
        "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=b",
    ]

    private static func mutate(_ input: [UInt8], using g: inout Generator) -> [UInt8] {
        var d = input
        for _ in 0..<Int.random(in: 1...6, using: &g) {
            switch Int.random(in: 0..<8, using: &g) {
            case 0 where !d.isEmpty:
                d[Int.random(in: 0..<d.count, using: &g)] ^= UInt8(1) << UInt8.random(in: 0...7, using: &g)
            case 1 where !d.isEmpty:
                // A character MIME treats specially.
                d[Int.random(in: 0..<d.count, using: &g)] = Array("\r\n-=?\";:<>()\\ \t".utf8).randomElement(using: &g)!
            case 2 where !d.isEmpty:
                d.removeLast(Int.random(in: 1...d.count, using: &g))
            case 3 where d.count >= 2:
                let i = Int.random(in: 0..<d.count, using: &g)
                d.removeSubrange(i..<min(d.count, i + Int.random(in: 1...64, using: &g)))
            case 4 where !d.isEmpty:
                // Repeat a stretch, as with a duplicated header or nested part.
                let i = Int.random(in: 0..<d.count, using: &g)
                d.insert(contentsOf: d[i..<min(d.count, i + Int.random(in: 1...256, using: &g))], at: i)
            case 5:
                let token = Array(tokens.randomElement(using: &g)!.utf8)
                d.insert(contentsOf: token, at: Int.random(in: 0...d.count, using: &g))
            case 6 where !d.isEmpty:
                d[Int.random(in: 0..<d.count, using: &g)] = UInt8.random(in: 0...255, using: &g)
            default:
                d += (0..<Int.random(in: 1...32, using: &g)).map { _ in UInt8.random(in: 0...255, using: &g) }
            }
        }
        return d
    }

    /// Everything a reader of the message might do, into attached and signed messages.
    private static func exercise(_ entity: MimeEntity, depth: Int = 0) {
        _ = (entity.subject, entity.date, entity.messageId, entity.from, entity.to, entity.cc, entity.sender, entity.replyTo, entity.bcc)
        _ = (entity.textBody, entity.htmlBody, entity.allIssues.count, entity.preamble, entity.epilogue)
        for header in entity.headers {
            _ = header.value
        }
        for part in entity.allParts.prefix(200) {
            _ = (part.contentType.parameters, part.contentDisposition, part.filename, part.contentId, part.contentLocation, part.baseURL)
            _ = (part.decodedBody.count, part.text, part.isAttachment)
        }
        for attachment in entity.attachments.prefix(50) {
            if let id = attachment.contentId {
                _ = entity.part(contentId: "cid:" + id)
            }
            if let location = attachment.contentLocation {
                _ = entity.part(url: location, baseURL: entity.htmlBodyPart?.baseURL)
            }
            if depth < 4, let embedded = attachment.embeddedMessage {
                exercise(embedded, depth: depth + 1)
            }
        }
        _ = entity.part(url: "../images/logo.png", baseURL: "http://example.com/a/b/")
        if depth < 4, let signed = entity.signed {
            _ = signed.signedData.count
            exercise(signed.content, depth: depth + 1)
        }
        if depth < 4, let opaque = entity.opaqueSigned {
            _ = (opaque.signedData.certificates.count, opaque.signedData.signers.count)
            if let content = opaque.content {
                exercise(content, depth: depth + 1)
            }
        }
    }

    private func seeds() throws -> [[UInt8]] {
        var seeds = [Array(Self.handMade.utf8)]
        for name in ["smime-signed", "pgp-signed", "opaque-signed"] {
            let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "eml"))
            seeds.append([UInt8](try Data(contentsOf: url)))
        }
        return seeds
    }

    func testDamagedMessages() throws {
        let seeds = try seeds()
        var g = Generator(state: 0x3A11)
        // The signed test messages are large, so each of these takes longer than the other tests' inputs.
        for _ in 0..<max(1, Self.iterations / 4) {
            let damaged = Self.mutate(seeds.randomElement(using: &g)!, using: &g)
            Self.exercise(MimeEntity(bytes: damaged))
        }
    }

    func testRandomTokens() {
        var g = Generator(state: 0x70C3)
        for _ in 0..<Self.iterations {
            let text = (0..<Int.random(in: 0...96, using: &g)).map { _ in Self.tokens.randomElement(using: &g)! }.joined()
            Self.exercise(MimeEntity(data: Data(text.utf8)))
        }
    }

    func testDamagedAddressLists() {
        let lists = [
            #""Smith, Bob" <bob@example.org>, carol@example.org (Carol (CJ) Jones), Team: a@x.test, b@x.test;"#,
            "=?UTF-8?Q?Jane_Do=C3=A9?= <@relay:jane@[IPv6:2001:db8::1]>, <>, undisclosed-recipients:;",
        ]
        var g = Generator(state: 0xADD5)
        for _ in 0..<Self.iterations {
            let damaged = Self.mutate(Array(lists.randomElement(using: &g)!.utf8), using: &g)
            for mailbox in MailAddress.parseList(String(decoding: damaged, as: UTF8.self)) {
                _ = mailbox.description
            }
        }
    }

    func testDamagedCms() throws {
        // The CMS SignedData inside the opaque-signed test message.
        let url = try XCTUnwrap(Bundle.module.url(forResource: "opaque-signed", withExtension: "eml"))
        let cms = MimeEntity(data: try Data(contentsOf: url)).decodedBody
        XCTAssertNotNil(MimeOpaqueSigned(cms: cms))

        var g = Generator(state: 0xC35)
        for _ in 0..<Self.iterations {
            var damaged = [UInt8](cms)
            // DER is lengths inside lengths: damage them as well as the content.
            for _ in 0..<Int.random(in: 1...4, using: &g) where !damaged.isEmpty {
                let i = Int.random(in: 0..<damaged.count, using: &g)
                damaged[i] = [0x00, 0x30, 0x80, 0x81, 0x82, 0x83, 0x84, 0x7F, 0xFF, UInt8.random(in: 0...255, using: &g)].randomElement(using: &g)!
            }
            if Bool.random(using: &g) {
                damaged.removeLast(Int.random(in: 0...damaged.count, using: &g))
            }
            if let opaque = MimeOpaqueSigned(cms: Data(damaged)) {
                _ = (opaque.signedData.digestAlgorithms, opaque.signedData.certificates.count, opaque.signedData.signers.map(\.signature))
                if let content = opaque.content {
                    Self.exercise(content)
                }
            }
            _ = CmsContentInfo(data: Data(damaged))?.kind
        }
    }

    /// The hand-made seed reads as intended, so the damage starts from a valid message.
    func testHandMadeSeed() {
        let message = MimeEntity(data: Data(Self.handMade.utf8))
        XCTAssertEqual("Settlement – draft", message.subject)
        XCTAssertEqual("Café soft break", message.textBody)
        XCTAssertEqual("Dra\u{E9}ft terms.pdf", message.attachments.first { $0.contentType.mimeType == "application/pdf" }?.filename)
        XCTAssertEqual("Invoice", message.attachments.compactMap(\.embeddedMessage).first?.subject)
        XCTAssertNotNil(message.part(contentId: "cid:image@ex"))
        XCTAssertEqual([], message.allIssues)
    }
}
