//
//  DkimSignatureTests.swift
//  MimeReaderTests
//

import Foundation
@testable import MimeReader
import XCTest
#if canImport(CryptoKit)
import CryptoKit
import Security
#endif

final class DkimSignatureTests: XCTestCase {
    /// The signed message in [RFC 8463] A.3.
    private let message = [
        "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;",
        " d=football.example.com; i=@football.example.com;",
        " q=dns/txt; s=brisbane; t=1528637909; h=from : to :",
        " subject : date : message-id : from : subject : date;",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
        " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
        " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;",
        " d=football.example.com; i=@football.example.com;",
        " q=dns/txt; s=test; t=1528637909; h=from : to : subject :",
        " date : message-id : from : subject : date;",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
        " b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3",
        " DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz",
        " dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=",
        "From: Joe SixPack <joe@football.example.com>",
        "To: Suzie Q <suzie@shopping.example.net>",
        "Subject: Is dinner ready?",
        "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
        "Message-ID: <20030712040037.46341.5F8J@football.example.com>",
        "",
        "Hi.",
        "",
        "We lost the game.  Are you hungry yet?",
        "",
        "Joe.",
        "",
    ]

    private func canonicalized(_ body: String, _ canonicalization: DkimSignature.Canonicalization) -> String {
        return Array(body.utf8).withUnsafeBufferPointer { String(decoding: DkimSignature.canonicalize($0, canonicalization), as: UTF8.self) }
    }

    func testReadsTheTags() throws {
        let entity = MimeEntity(data: Data(message.joined(separator: "\r\n").utf8))
        let signature = try XCTUnwrap(entity.dkimSignatures.first)
        XCTAssertEqual(signature.domain, "football.example.com")
        XCTAssertEqual(signature.selector, "brisbane")
        XCTAssertEqual(signature.identity, "@football.example.com")
        XCTAssertEqual(signature.algorithm, "ed25519-sha256")
        XCTAssertEqual(signature.hashAlgorithm, .sha256)
        XCTAssertEqual(signature.headerCanonicalization, .relaxed)
        XCTAssertEqual(signature.bodyCanonicalization, .relaxed)
        XCTAssertEqual(signature.signedFields, ["from", "to", "subject", "date", "message-id", "from", "subject", "date"])
        XCTAssertEqual(signature.date, Date(timeIntervalSince1970: 1_528_637_909))
        XCTAssertEqual(signature.signature?.count, 64)
        XCTAssertEqual(signature.bodyHash?.count, 32)
        XCTAssertNil(signature.bodyLength)
        XCTAssertNil(signature.expirationDate)
    }

    #if canImport(CryptoKit)
    func testBodyHash() throws {
        for ending in ["\r\n", "\n"] {
            let entity = MimeEntity(data: Data(message.joined(separator: ending).utf8))
            XCTAssertEqual(entity.dkimSignatures.map(\.selector), ["brisbane", "test"])
            for signature in entity.dkimSignatures {
                XCTAssertEqual(Data(SHA256.hash(data: try XCTUnwrap(signature.signedBody(of: entity)))), signature.bodyHash)
            }
        }
        let changed = MimeEntity(data: Data(message.joined(separator: "\r\n").replacingOccurrences(of: "lost", with: "won").utf8))
        let signature = try XCTUnwrap(changed.dkimSignatures.first)
        XCTAssertNotEqual(Data(SHA256.hash(data: try XCTUnwrap(signature.signedBody(of: changed)))), signature.bodyHash)

        // The hashes of an empty body, from [RFC 6376] 3.4.3 and 3.4.4.
        XCTAssertEqual(Data(SHA256.hash(data: Data(canonicalized("", .simple).utf8))).base64EncodedString(), "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=")
        XCTAssertEqual(Data(SHA256.hash(data: Data(canonicalized("", .relaxed).utf8))).base64EncodedString(), "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
        XCTAssertEqual(Data(Insecure.SHA1.hash(data: Data(canonicalized("", .simple).utf8))).base64EncodedString(), "uoq1oCgLlTqpdDX/iUbLy7J1Wic=")
    }
    #endif

    func testCanonicalization() {
        // The example in [RFC 6376] 3.4.5.
        XCTAssertEqual(canonicalized(" C \r\nD \t E\r\n\r\n\r\n", .relaxed), " C\r\nD E\r\n")
        XCTAssertEqual(canonicalized(" C \r\nD \t E\r\n\r\n\r\n", .simple), " C \r\nD \t E\r\n")
        // Lines of spaces at the end are empty only in the relaxed form, and a last line without an ending is given one.
        XCTAssertEqual(canonicalized("a\r\n \t\r\n", .relaxed), "a\r\n")
        XCTAssertEqual(canonicalized("a\r\n \r\n", .simple), "a\r\n \r\n")
        XCTAssertEqual(canonicalized("a\n\nb", .relaxed), "a\r\n\r\nb\r\n")
        XCTAssertEqual(canonicalized("a", .simple), "a\r\n")
        XCTAssertEqual(canonicalized("\r\n\r\n", .simple), "\r\n")
        XCTAssertEqual(canonicalized(" \r\n\r\n", .relaxed), "")
        // A CR that isn't part of a line ending is kept.
        XCTAssertEqual(canonicalized("a\rb\r", .simple), "a\rb\r\r\n")
    }

    func testCanonicalizationTag() throws {
        func tag(_ value: String) throws -> [DkimSignature.Canonicalization?] {
            let signature = try XCTUnwrap(DkimSignature("a=rsa-sha1; c=\(value)"))
            return [signature.headerCanonicalization, signature.bodyCanonicalization]
        }
        XCTAssertEqual(try tag("relaxed"), [.relaxed, .simple])
        XCTAssertEqual(try tag("simple/relaxed"), [.simple, .relaxed])
        XCTAssertEqual(try tag("relaxed/other"), [.relaxed, nil])
        XCTAssertEqual(DkimSignature("a=rsa-sha1")?.bodyCanonicalization, .simple)
        XCTAssertEqual(DkimSignature("a=rsa-sha1")?.hashAlgorithm, .sha1)
        XCTAssertNil(DkimSignature("a=rsa-md5")?.hashAlgorithm)
    }

    /// The TXT records in [RFC 8463] A.2.
    private let ed25519Record = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
    private let rsaRecord = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR"
        + "iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC"
        + "DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3"
        + "Ip3G+2kryOTIKT+l/K4w3QIDAQAB"

    #if canImport(CryptoKit)
    /// Whether the two signatures in [RFC 8463] A.3 are right for a message.
    private func verified(_ text: String) throws -> [Bool] {
        let entity = MimeEntity(data: Data(text.utf8))
        let signatures = entity.dkimSignatures
        XCTAssertEqual(signatures.map(\.publicKeyName), ["brisbane._domainkey.football.example.com", "test._domainkey.football.example.com"])

        let ed25519 = try XCTUnwrap(DkimPublicKey(record: ed25519Record))
        XCTAssertTrue(ed25519.allows(signatures[0]))
        XCTAssertFalse(ed25519.allows(signatures[1]))
        XCTAssertNil(ed25519.rsaPublicKey)
        // [RFC 8463] 3: the SHA-256 hash of the header is what's signed.
        let hash = Data(SHA256.hash(data: try XCTUnwrap(signatures[0].signedHeader(of: entity))))
        let first = try Curve25519.Signing.PublicKey(rawRepresentation: try XCTUnwrap(ed25519.data))
            .isValidSignature(try XCTUnwrap(signatures[0].signature), for: hash)

        let rsa = try XCTUnwrap(DkimPublicKey(record: rsaRecord))
        XCTAssertTrue(rsa.allows(signatures[1]))
        let key = try XCTUnwrap(SecKeyCreateWithData(try XCTUnwrap(rsa.rsaPublicKey) as CFData, [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ] as CFDictionary, nil))
        let second = SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, try XCTUnwrap(signatures[1].signedHeader(of: entity)) as CFData,
                                           try XCTUnwrap(signatures[1].signature) as CFData, nil)
        return [first, second]
    }

    func testVerifiesTheExample() throws {
        let text = message.joined(separator: "\r\n")
        XCTAssertEqual(try verified(text), [true, true])
        XCTAssertEqual(try verified(message.joined(separator: "\n")), [true, true])
        // Changes that the relaxed form ignores, a field that isn't signed, and another program's signature.
        XCTAssertEqual(try verified(text.replacingOccurrences(of: "Subject: Is dinner", with: "SUBJECT :  Is\r\n\tdinner")), [true, true])
        XCTAssertEqual(try verified("Received: from a.example\r\n" + text), [true, true])
        XCTAssertEqual(try verified("From a@a.example Fri Jul 11 21:00:37 2003\r\n" + text), [true, true])
        // The body's own hash is signed, not the body.
        XCTAssertEqual(try verified(text.replacingOccurrences(of: "lost", with: "won")), [true, true])

        XCTAssertEqual(try verified(text.replacingOccurrences(of: "Is dinner", with: "Was dinner")), [false, false])
        // h= names Subject twice and the message has one, so a second can't be added.
        XCTAssertEqual(try verified("Subject: Another\r\n" + text), [false, false])
        XCTAssertEqual(try verified(text.replacingOccurrences(of: "t=1528637909", with: "t=1528637910")), [false, false])
    }
    #endif

    private func canonicalized(field: String, _ canonicalization: DkimSignature.Canonicalization) -> String {
        var output: [UInt8] = []
        Array(field.utf8).withUnsafeBufferPointer { DkimSignature.canonicalize(field: $0, canonicalization, to: &output) }
        return String(decoding: output, as: UTF8.self)
    }

    func testHeaderCanonicalization() {
        // The example in [RFC 6376] 3.4.5.
        XCTAssertEqual(canonicalized(field: "A: X", .relaxed), "a:X")
        XCTAssertEqual(canonicalized(field: "B : Y\t\r\n\tZ  ", .relaxed), "b:Y Z")
        XCTAssertEqual(canonicalized(field: "B : Y\t\r\n\tZ  ", .simple), "B : Y\t\r\n\tZ  ")
        XCTAssertEqual(canonicalized(field: "B : Y\n\tZ", .simple), "B : Y\r\n\tZ")
        XCTAssertEqual(canonicalized(field: "Empty:", .relaxed), "empty:")
        XCTAssertEqual(canonicalized(field: "Empty: \r\n ", .relaxed), "empty:")
    }

    func testSignedHeader() throws {
        func signedHeader(_ text: String) throws -> String? {
            let entity = MimeEntity(data: Data(text.utf8))
            return try XCTUnwrap(entity.dkimSignatures.first).signedHeader(of: entity).map { String(decoding: $0, as: UTF8.self) }
        }
        // The last field with a name is signed first, the text between b= and the next tag is left out, and bh= is kept.
        XCTAssertEqual(try signedHeader("DKIM-Signature: h=a:A:b:a;\r\n b = x y\r\n z ; bh=q=\r\nA: 1\r\nB:  2 \r\nA: 3\r\n\r\n"),
                       "A: 3\r\nA: 1\r\nB:  2 \r\nDKIM-Signature: h=a:A:b:a;\r\n b =; bh=q=")
        XCTAssertEqual(try signedHeader("DKIM-Signature: c=relaxed; bh=q; h=a; b=x\r\n y\r\nA: 1\r\n\r\n"), "a:1\r\ndkim-signature:c=relaxed; bh=q; h=a; b=")
        XCTAssertNil(try signedHeader("DKIM-Signature: c=other; h=a; b=x\r\nA: 1\r\n\r\n"))

        // A signature can sign the one before it, and a signature from another message has no header here.
        let entity = MimeEntity(data: Data("DKIM-Signature: c=relaxed; d=b; h=dkim-signature; b=2\r\nDKIM-Signature: d=a; b=1\r\n\r\n".utf8))
        XCTAssertEqual(entity.dkimSignatures[0].signedHeader(of: entity),
                       Data("dkim-signature:d=a; b=1\r\ndkim-signature:c=relaxed; d=b; h=dkim-signature; b=".utf8))
        XCTAssertNil(try XCTUnwrap(DkimSignature("d=c; b=1")).signedHeader(of: entity))
    }

    func testPublicKey() throws {
        let signature = try XCTUnwrap(DkimSignature("a=rsa-sha256; d=a.example; i=@mail.a.example"))
        func key(_ record: String) throws -> DkimPublicKey { try XCTUnwrap(DkimPublicKey(record: record)) }
        XCTAssertEqual(try key("p=AAAA").keyType, .rsa)
        XCTAssertNil(try key("k=dsa; p=AAAA").keyType)
        XCTAssertTrue(try key("v=DKIM1; p=").isRevoked)
        XCTAssertNil(try key("p=").data)
        XCTAssertFalse(try key("p=AAAA").isRevoked)
        XCTAssertTrue(try key("t=s:y; p=AAAA").isTesting)
        XCTAssertNil(try key("p=AAAA").rsaPublicKey)

        XCTAssertTrue(try key("p=AAAA").allows(signature))
        XCTAssertTrue(try key("h=sha1:sha256; s=email; p=AAAA").allows(signature))
        XCTAssertFalse(try key("h=sha1; p=AAAA").allows(signature))
        XCTAssertFalse(try key("s=other; p=AAAA").allows(signature))
        XCTAssertFalse(try key("k=ed25519; p=AAAA").allows(signature))
        XCTAssertFalse(try key("t=s; p=AAAA").allows(signature))
        XCTAssertTrue(try key("t=s; p=AAAA").allows(try XCTUnwrap(DkimSignature("a=rsa-sha256; d=a.example; i=user@A.example"))))

        XCTAssertNil(DkimPublicKey(record: "v=spf1 -all"))
        XCTAssertNil(DkimPublicKey(record: "v=DKIM2; p=AAAA"))
        XCTAssertNil(DkimPublicKey(record: "v=DKIM1; k=rsa"))

        // A key can be written as an RSAPublicKey, without the SubjectPublicKeyInfo around it.
        let rsa = try XCTUnwrap(try key(rsaRecord).rsaPublicKey)
        XCTAssertEqual(try key("p=" + rsa.base64EncodedString()).rsaPublicKey, rsa)
        XCTAssertNil(try key("p=" + rsa.dropLast().base64EncodedString()).rsaPublicKey)
    }

    func testPublicKeyName() {
        XCTAssertEqual(DkimSignature("s=2026.mail; d=a.example")?.publicKeyName, "2026.mail._domainkey.a.example")
        XCTAssertNil(DkimSignature("d=a.example")?.publicKeyName)
        XCTAssertNil(DkimSignature("s=; d=a.example")?.publicKeyName)
    }

    func testBodyLength() throws {
        let entity = MimeEntity(data: Data("Subject: a\r\n\r\nHello\r\nadded later\r\n".utf8))
        XCTAssertEqual(DkimSignature("l=7")?.signedBody(of: entity), Data("Hello\r\n".utf8))
        XCTAssertEqual(DkimSignature("l=7")?.canonicalBody(of: entity), entity.body)
        XCTAssertNil(try XCTUnwrap(DkimSignature("c=simple/other")).canonicalBody(of: entity))
        XCTAssertEqual(DkimSignature("l=0")?.signedBody(of: entity), Data())
        XCTAssertNil(try XCTUnwrap(DkimSignature("l=21")).signedBody(of: entity))
        XCTAssertNil(try XCTUnwrap(DkimSignature("l=-1")).signedBody(of: entity))
        XCTAssertNil(try XCTUnwrap(DkimSignature("l=99999999999999999999")).signedBody(of: entity))
        XCTAssertEqual(DkimSignature("a=rsa-sha256")?.signedBody(of: entity), entity.body)
    }

    func testInvalidFields() {
        XCTAssertNil(DkimSignature("v=1; d=a.example; d=b.example"))
        XCTAssertNil(DkimSignature("v=1; nothing"))
        XCTAssertNil(DkimSignature("=1"))
        XCTAssertEqual(DkimSignature("")?.tags, [:])
        XCTAssertEqual(DkimSignature("v=1;;")?.tags, ["v": "1"])
    }
}
