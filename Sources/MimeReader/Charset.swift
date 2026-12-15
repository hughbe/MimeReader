//
//  Charset.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import CodePages
import Foundation

/// Decodes text in a MIME charset ([RFC 2046] 4.1.2, [RFC 2978] names), with CodePages, so that it decodes the same way on
/// every platform.
internal enum Charset {
    /// Decodes bytes labelled with a charset. Never fails: bytes that are not valid in the charset, or in a charset CodePages
    /// doesn't decode, are read as UTF-8 if they are valid UTF-8, and as Windows-1252 otherwise.
    ///
    /// As mail readers do, US-ASCII and ISO-8859-1 are read as Windows-1252, their superset: messages labelled with them often
    /// contain Windows-1252's curly quotes and dashes in 0x80-0x9F, where ISO-8859-1 has only control characters.
    static func decode<Bytes: Collection>(_ bytes: Bytes, charset: String?) -> String where Bytes.Element == UInt8 {
        if !bytes.contains(where: { $0 >= 0x80 }), !isWide(charset) {
            return String(decoding: bytes, as: UTF8.self)
        }

        return CodePages.decodeLeniently(bytes, charset: charset ?? "us-ascii")
    }

    /// Whether a charset encodes ASCII text with more than one byte per character, so that 7-bit bytes are not ASCII.
    private static func isWide(_ charset: String?) -> Bool {
        guard let charset = charset.map(normalize) else {
            return false
        }

        return charset.hasPrefix("utf-16") || charset.hasPrefix("utf-32") || charset.hasPrefix("ucs-") ||
            charset.hasPrefix("iso-2022") || charset == "utf-7" || charset == "hz-gb-2312"
    }

    /// Lowercased, trimmed, with an RFC 2231 language suffix ("utf-8*en") removed.
    static func normalize(_ charset: String) -> String {
        var name = charset.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let star = name.firstIndex(of: "*") {
            name = String(name[..<star])
        }
        if name.hasPrefix("\""), name.hasSuffix("\""), name.count >= 2 {
            name = String(name.dropFirst().dropLast())
        }

        return name
    }
}
