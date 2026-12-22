//
//  DkimSignatureTests.swift
//  MimeReaderTests
//

import Foundation
@testable import MimeReader
import XCTest
#if canImport(CryptoKit)
import CryptoKit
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
