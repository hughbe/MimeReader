//
//  MailAddressTests.swift
//
//
//  Created by Hugh Bellamy on 15/12/2026.
//

import Foundation
import MimeReader
import XCTest

final class MailAddressTests: XCTestCase {
    private func parse(_ value: String) -> [MailAddress] {
        return MailAddress.parseList(value)
    }

    // MARK: - [RFC 5322] 3.4 Forms

    func testBareAddress() {
        XCTAssertEqual([MailAddress(name: nil, address: "jdoe@example.org")], parse("jdoe@example.org"))
    }

    func testNameAndAngleAddress() {
        XCTAssertEqual([MailAddress(name: "John Doe", address: "jdoe@machine.example")], parse("John Doe <jdoe@machine.example>"))
        XCTAssertEqual([MailAddress(name: nil, address: "jdoe@machine.example")], parse("<jdoe@machine.example>"))
    }

    func testQuotedNameWithCommaIsOneMailbox() {
        XCTAssertEqual([
            MailAddress(name: "Smith, Bob", address: "bob@example.org"),
            MailAddress(name: "Carol", address: "carol@example.org"),
        ], parse(#""Smith, Bob" <bob@example.org>, Carol <carol@example.org>"#))
    }

    func testQuotedPairsAreUnescaped() {
        XCTAssertEqual([MailAddress(name: #"Joe Q. "The Man" Public"#, address: "john.q.public@example.com")],
                       parse(#""Joe Q. \"The Man\" Public" <john.q.public@example.com>"#))
    }

    func testQuotedAndUnquotedWordsInOneName() {
        XCTAssertEqual([MailAddress(name: "Smith Bob", address: "bob@example.org")], parse(#""Smith" Bob <bob@example.org>"#))
    }

    func testRFC5322AppendixA13Example() {
        // [RFC 5322] A.1.3 Group Addresses.
        let list = parse("A Group:Ed Jones <c@a.test>,joe@where.test,John <jdoe@one.test>;, Undisclosed recipients:;")
        XCTAssertEqual([
            MailAddress(name: "Ed Jones", address: "c@a.test", group: "A Group"),
            MailAddress(name: nil, address: "joe@where.test", group: "A Group"),
            MailAddress(name: "John", address: "jdoe@one.test", group: "A Group"),
        ], list)
    }

    func testEmptyGroupGivesNoMailboxes() {
        XCTAssertEqual([], parse("undisclosed-recipients:;"))
    }

    func testMailboxesAfterAGroup() {
        XCTAssertEqual([
            MailAddress(name: nil, address: "a@example.org", group: "Team"),
            MailAddress(name: nil, address: "b@example.org"),
        ], parse("Team: a@example.org; b@example.org"))
    }

    func testRFC5322AppendixA51Comments() {
        // [RFC 5322] A.5 White Space, Comments, and Other Oddities.
        let list = parse("Pete(A nice \\) chap) <pete(his account)@silly.test(his host)>")
        XCTAssertEqual([MailAddress(name: "Pete", address: "pete@silly.test")], list)
    }

    func testOldFormWithNameInComment() {
        XCTAssertEqual([MailAddress(name: "Carol Jones", address: "carol@example.org")], parse("carol@example.org (Carol Jones)"))
    }

    func testNestedComment() {
        XCTAssertEqual([MailAddress(name: "Carol (CJ) Jones", address: "carol@example.org")], parse("carol@example.org (Carol (CJ) Jones)"))
    }

    func testObsoleteRoute() {
        // [RFC 5322] 4.4 obs-route.
        XCTAssertEqual([MailAddress(name: "Joe", address: "joe@example.com")], parse("Joe <@relay1.test,@relay2.test:joe@example.com>"))
    }

    func testDomainLiteralColonsDontStartAGroup() {
        XCTAssertEqual([MailAddress(name: nil, address: "jane@[IPv6:2001:db8::1]")], parse("jane@[IPv6:2001:db8::1]"))
    }

    func testQuotedLocalPartKeepsItsQuotes() {
        XCTAssertEqual([MailAddress(name: nil, address: #""john doe"@example.com"#)], parse(#""john doe"@example.com"#))
        XCTAssertEqual([MailAddress(name: "John", address: #""john doe"@example.com"#)], parse(#"John <"john doe"@example.com>"#))
    }

    func testEmptyAngleAddress() {
        // A bounce's Return-Path is "<>".
        XCTAssertEqual([], parse("<>"))
        XCTAssertEqual([MailAddress(name: "Mail Delivery System", address: nil)], parse("Mail Delivery System <>"))
    }

    func testEmptyEntriesAreSkipped() {
        XCTAssertEqual([MailAddress(name: nil, address: "a@example.org"), MailAddress(name: nil, address: "b@example.org")],
                       parse(" , a@example.org,, b@example.org ,"))
        XCTAssertEqual([], parse(""))
    }

    func testNameWithoutAddress() {
        // Seen in Outlook's copy of a message's headers: "To: "Sven Sielenkemper"".
        XCTAssertEqual([MailAddress(name: "Sven Sielenkemper", address: nil), MailAddress(name: nil, address: "niklas@example.com")],
                       parse(#""Sven Sielenkemper", <niklas@example.com>"#))
        XCTAssertEqual([MailAddress(name: "Sven Sielenkemper", address: nil)], parse("Sven Sielenkemper"))
        XCTAssertEqual([MailAddress(name: nil, address: "root")], parse("root"))
    }

    func testFoldedWhitespaceInName() {
        XCTAssertEqual([MailAddress(name: "Mary Smith", address: "mary@x.test")], parse("Mary\r\n  Smith <mary@x.test>"))
    }

    // MARK: - [RFC 2047] Encoded words

    func testEncodedWordsInName() {
        XCTAssertEqual([MailAddress(name: "Jane Doé", address: "jane@example.com")], parse("=?UTF-8?Q?Jane_Do=C3=A9?= <jane@example.com>"))
        XCTAssertEqual([MailAddress(name: "Keld Jørn Simonsen", address: "keld@dkuug.dk")],
                       parse("=?ISO-8859-1?Q?Keld_J=F8rn_Simonsen?= <keld@dkuug.dk>"))
        XCTAssertEqual([MailAddress(name: "日本語", address: "a@example.jp")], parse("=?UTF-8?B?5pel5pys6Kqe?= <a@example.jp>"))
    }

    func testEncodedCommaDoesNotSplit() {
        // An encoded comma ("=2C") is text, so it doesn't separate mailboxes: the list is read before the words are decoded.
        XCTAssertEqual([MailAddress(name: "Smith, Bob", address: "bob@example.org")], parse("=?UTF-8?Q?Smith=2C_Bob?= <bob@example.org>"))
    }

    func testEncodedWordSplitAcrossTwoWords() {
        // "é" is two UTF-8 bytes, split between two encoded words.
        XCTAssertEqual([MailAddress(name: "Jane Doé", address: "jane@example.com")],
                       parse("=?UTF-8?Q?Jane_Do=C3?= =?UTF-8?Q?=A9?= <jane@example.com>"))
    }

    func testEncodedWordInQuotedString() {
        // Not allowed by [RFC 2047] 5, but common: writers quote names that contain encoded words.
        XCTAssertEqual([MailAddress(name: "Jane Doé", address: "jane@example.com")], parse(#""=?UTF-8?Q?Jane_Do=C3=A9?=" <jane@example.com>"#))
    }

    // MARK: - Description

    func testDescription() {
        XCTAssertEqual("Jane <jane@example.com>", MailAddress(name: "Jane", address: "jane@example.com").description)
        XCTAssertEqual("jane@example.com", MailAddress(name: "jane@example.com", address: "jane@example.com").description)
        XCTAssertEqual("jane@example.com", MailAddress(name: nil, address: "jane@example.com").description)
        XCTAssertEqual("Jane", MailAddress(name: "Jane", address: nil).description)
    }

    // MARK: - MimeEntity

    func testHeaderAccessors() {
        let message = MimeEntity(data: Data([
            "From: =?UTF-8?Q?Jane_Do=C3=A9?= <jane@example.com>",
            "Sender: Assistant <pa@example.com>",
            "Reply-To: replies@example.com",
            #"To: "Smith, Bob" <bob@example.org>, carol@example.org (Carol Jones)"#,
            "To: dave@example.org",
            "Cc: Legal: dan@example.org, erin@example.org;",
            "Bcc:",
            "",
            "Body",
        ].joined(separator: "\r\n").utf8))

        XCTAssertEqual([MailAddress(name: "Jane Doé", address: "jane@example.com")], message.from)
        XCTAssertEqual(MailAddress(name: "Assistant", address: "pa@example.com"), message.sender)
        XCTAssertEqual([MailAddress(name: nil, address: "replies@example.com")], message.replyTo)
        XCTAssertEqual(["bob@example.org", "carol@example.org", "dave@example.org"], message.to.map(\.address))
        XCTAssertEqual(["Smith, Bob", "Carol Jones", nil], message.to.map(\.name))
        XCTAssertEqual([MailAddress(name: nil, address: "dan@example.org", group: "Legal"),
                        MailAddress(name: nil, address: "erin@example.org", group: "Legal")], message.cc)
        XCTAssertEqual([], message.bcc)
        XCTAssertEqual([], message.addresses("Resent-To"))
    }

    func testOpaqueSignedTestMessage() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "opaque-signed", withExtension: "eml"))
        let message = MimeEntity(data: try Data(contentsOf: url))
        XCTAssertEqual([MailAddress(name: nil, address: "signer@example.com")], message.from)
        XCTAssertEqual([MailAddress(name: nil, address: "reader@example.com")], message.to)
        XCTAssertNil(message.sender)
    }
}
