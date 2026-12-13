//
//  MimeURLTests.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation
import MimeReader
import XCTest

final class MimeURLTests: XCTestCase {
    /// [RFC 3986] 5.4 Reference Resolution Examples, with the base "http://a/b/c/d;p?q".
    func testRFC3986Examples() {
        let base = "http://a/b/c/d;p?q"
        let examples: [(String, String)] = [
            // 5.4.1 Normal Examples
            ("g:h", "g:h"), ("g", "http://a/b/c/g"), ("./g", "http://a/b/c/g"), ("g/", "http://a/b/c/g/"), ("/g", "http://a/g"),
            ("//g", "http://g"), ("?y", "http://a/b/c/d;p?y"), ("g?y", "http://a/b/c/g?y"), ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"), ("g?y#s", "http://a/b/c/g?y"), (";x", "http://a/b/c/;x"), ("g;x", "http://a/b/c/g;x"),
            ("g;x?y#s", "http://a/b/c/g;x?y"), ("", "http://a/b/c/d;p?q"), (".", "http://a/b/c/"), ("./", "http://a/b/c/"),
            ("..", "http://a/b/"), ("../", "http://a/b/"), ("../g", "http://a/b/g"), ("../..", "http://a/"), ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            // 5.4.2 Abnormal Examples
            ("../../../g", "http://a/g"), ("../../../../g", "http://a/g"), ("/./g", "http://a/g"), ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."), (".g", "http://a/b/c/.g"), ("g..", "http://a/b/c/g.."), ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"), ("./g/.", "http://a/b/c/g/"), ("g/./h", "http://a/b/c/g/h"), ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"), ("g;x=1/../y", "http://a/b/c/y"), ("g?y/./x", "http://a/b/c/g?y/./x"),
            ("g?y/../x", "http://a/b/c/g?y/../x"), ("g#s/./x", "http://a/b/c/g"), ("g#s/../x", "http://a/b/c/g"),
        ]
        for (reference, expected) in examples {
            XCTAssertEqual(expected, MimeURL.resolve(reference, base: base), reference)
        }
    }

    /// [RFC 2557] 5 Without a base, relative URLs resolve against "thismessage:/".
    func testThisMessage() {
        XCTAssertEqual("thismessage:/image.png", MimeURL.resolve("image.png"))
        XCTAssertEqual("thismessage:/images/a.png", MimeURL.resolve("./images/x/../a.png"))
        XCTAssertEqual("thismessage:/b/c.png", MimeURL.resolve("c.png", base: "b/index.html"))
        XCTAssertEqual("http://example.com/a.png", MimeURL.resolve("HTTP://Example.COM/a.png"))
    }

    func testNormalization() {
        XCTAssertEqual("thismessage:/my image.png", MimeURL.resolve("my%20image.png"))
        XCTAssertEqual("thismessage:/my image.png", MimeURL.resolve("my image.png"))
        XCTAssertEqual("thismessage:/caf\u{E9}.png", MimeURL.resolve("caf%C3%A9.png"))
        XCTAssertEqual("thismessage:/a.png", MimeURL.resolve("  <a.png> "))
        XCTAssertEqual("thismessage:/a.png", MimeURL.resolve("\"a.png\""))
        XCTAssertEqual("thismessage:/ab.png", MimeURL.resolve("a\r\n b.png".replacingOccurrences(of: " ", with: "")))
        XCTAssertEqual("thismessage:/", MimeURL.resolve(""))
        XCTAssertEqual("http://a/%zz", MimeURL.resolve("%zz", base: "http://a/"))
    }

    func testPartByURL() {
        let message = MimeEntity(data: Data([
            "Content-Type: multipart/related; boundary=b",
            "Content-Location: http://example.com/dir/page.mht",
            "",
            "--b",
            "Content-Type: text/html",
            "Content-Location: page.html",
            "",
            "<img src=\"img/a.png\"><img src=\"cid:x@y\"><img src=\"http://other.example/c.png\">",
            "--b",
            "Content-Type: image/png",
            "Content-Location: img/a.png",
            "",
            "A",
            "--b",
            "Content-Type: image/png",
            "Content-ID: <x@y>",
            "",
            "B",
            "--b",
            "Content-Type: image/png",
            "Content-Location: HTTP://Other.Example/c.png",
            "",
            "C",
            "--b",
            "Content-Type: image/png",
            "Content-Base: http://base.example/",
            "Content-Location: d.png",
            "",
            "D",
            "--b--",
        ].joined(separator: "\r\n").utf8))
        let html = message.htmlBodyPart
        XCTAssertEqual("page.html", html?.baseURL)

        // Relative to the multipart's Content-Location, given the HTML's base.
        XCTAssertEqual("A", message.part(url: "img/a.png", baseURL: "http://example.com/dir/page.html")?.text)
        XCTAssertEqual("A", message.part(url: "http://example.com/dir/img/a.png")?.text)
        XCTAssertEqual("A", message.part(url: "./img/../img/a.png", baseURL: "http://example.com/dir/")?.text)
        XCTAssertNil(message.part(url: "img/a.png"))
        XCTAssertEqual("B", message.part(url: "cid:x@y")?.text)
        XCTAssertEqual("C", message.part(url: "http://other.example/c.png")?.text)
        XCTAssertEqual("D", message.part(url: "http://base.example/d.png")?.text)
        XCTAssertNil(message.part(url: "http://example.com/dir/missing.png"))
    }

    func testPartByRelativeURLWithoutBase() {
        let message = MimeEntity(data: Data([
            "Content-Type: multipart/related; boundary=b",
            "",
            "--b",
            "Content-Type: text/html",
            "",
            "<img src=\"1.jpg\">",
            "--b",
            "Content-Type: image/jpeg",
            "Content-Location: 1.jpg",
            "",
            "one",
            "--b--",
        ].joined(separator: "\r\n").utf8))
        XCTAssertEqual("one", message.part(url: "1.jpg")?.text)
        XCTAssertEqual("one", message.part(url: "./1.jpg")?.text)
        XCTAssertNil(message.part(url: "2.jpg"))
    }
}
