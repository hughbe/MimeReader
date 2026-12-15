//
//  EncodedWords.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

/// [RFC 2047] Encoded words, "=?charset?B?...?=" and "=?charset?Q?...?=", which carry non-ASCII text in headers.
import CodePages

internal enum EncodedWords {
    /// Decodes the encoded words in a header value, leaving other text as it is. Whitespace between two encoded words is removed
    /// (6.2), and the bytes of adjacent words in the same charset are decoded together, so a character split across two words, as
    /// writers often split UTF-8, still decodes.
    static func decode(_ value: String) -> String {
        guard value.contains("=?") else {
            return value
        }

        let bytes = Array(value.utf8)
        var output = ""
        var pendingBytes = [UInt8]()
        var pendingCharset: String?
        var index = 0
        var textStart = 0

        func flushPending() {
            if let charset = pendingCharset {
                output += CodePages.decodeLeniently(pendingBytes, charset: charset)
                pendingBytes.removeAll(keepingCapacity: true)
                pendingCharset = nil
            }
        }

        while index < bytes.count {
            guard bytes[index] == UInt8(ascii: "="), index + 1 < bytes.count, bytes[index + 1] == UInt8(ascii: "?"),
                  let word = parseWord(bytes, at: index) else {
                index += 1
                continue
            }

            // Text before the word, unless it is only whitespace between two encoded words.
            let between = bytes[textStart..<index]
            let onlyWhitespace = between.allSatisfy { $0 == UInt8(ascii: " ") || $0 == UInt8(ascii: "\t") ||
                $0 == UInt8(ascii: "\r") || $0 == UInt8(ascii: "\n") }
            if !(pendingCharset != nil && onlyWhitespace) {
                flushPending()
                output += String(decoding: between, as: UTF8.self)
            }

            // Adjacent words in the same charset are decoded together, since a multi-byte character can be split
            // between them. "UTF-8" and "utf-8*en" are the same charset.
            if let pending = pendingCharset, !isSameCharset(pending, word.charset) {
                flushPending()
            }
            pendingCharset = pendingCharset ?? word.charset
            pendingBytes += word.bytes
            index = word.end
            textStart = word.end
        }

        flushPending()
        output += String(decoding: bytes[textStart...], as: UTF8.self)
        return output
    }

    /// Parses "=?charset?encoding?text?=" at `start`. Nil if it is not an encoded word.
    private static func parseWord(_ bytes: [UInt8], at start: Int) -> (charset: String, bytes: [UInt8], end: Int)? {
        var index = start + 2
        let charsetStart = index
        while index < bytes.count && bytes[index] != UInt8(ascii: "?") {
            if isSpace(bytes[index]) || index - charsetStart > 64 {
                return nil
            }
            index += 1
        }
        guard index + 2 < bytes.count, index > charsetStart, bytes[index + 2] == UInt8(ascii: "?") else {
            return nil
        }

        let charset = String(decoding: bytes[charsetStart..<index], as: UTF8.self)
        let encoding = bytes[index + 1] | 0x20
        guard encoding == UInt8(ascii: "b") || encoding == UInt8(ascii: "q") else {
            return nil
        }

        let textStart = index + 3
        index = textStart
        // An encoded word contains no whitespace (5). Writers keep to the 75 characters 2 allows less often, so the limit here
        // is longer, but still bounds the time an unclosed "=?" can take.
        let limit = min(bytes.count, textStart + 8192)
        while index + 1 < limit && !(bytes[index] == UInt8(ascii: "?") && bytes[index + 1] == UInt8(ascii: "=")) {
            if isSpace(bytes[index]) {
                return nil
            }
            index += 1
        }
        guard index + 1 < limit else {
            return nil
        }

        let text = bytes[textStart..<index]
        let decoded = encoding == UInt8(ascii: "b") ? TransferEncoding.decodeBase64(text) : TransferEncoding.decodeQ(text)
        return (charset, decoded, index + 2)
    }

    /// Whether two charset names name the same charset: the same code page, or the same name ignoring case.
    private static func isSameCharset(_ first: String, _ second: String) -> Bool {
        if let firstCodePage = CodePages.codePage(charset: first), let secondCodePage = CodePages.codePage(charset: second) {
            return firstCodePage == secondCodePage
        }
        return first.lowercased() == second.lowercased()
    }

    private static func isSpace(_ byte: UInt8) -> Bool {
        return byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\t") || byte == UInt8(ascii: "\r") || byte == UInt8(ascii: "\n")
    }
}
