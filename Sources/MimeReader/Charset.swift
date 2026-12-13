//
//  Charset.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation
#if canImport(Darwin)
import CoreFoundation
#endif

/// Decodes text in a MIME charset ([RFC 2046] 4.1.2, [RFC 2978] names).
internal enum Charset {
    /// Decodes bytes labelled with a charset. Never fails: bytes that are not valid in the charset, or in an unknown charset,
    /// are read as UTF-8 if they are valid UTF-8, and as Windows-1252 otherwise.
    ///
    /// As mail readers do, US-ASCII and ISO-8859-1 are read as Windows-1252, their superset: messages labelled with them often
    /// contain Windows-1252's curly quotes and dashes in 0x80-0x9F, where ISO-8859-1 has only control characters.
    static func decode<Bytes: Collection>(_ bytes: Bytes, charset: String?) -> String where Bytes.Element == UInt8 {
        if !bytes.contains(where: { $0 >= 0x80 }), !isWide(charset) {
            return String(decoding: bytes, as: UTF8.self)
        }

        let name = charset.map(normalize) ?? "us-ascii"
        switch name {
        case "us-ascii", "ascii", "iso-8859-1", "latin1", "l1", "iso8859-1", "iso_8859-1", "cp819", "windows-1252", "cp1252",
             "x-cp1252":
            return Windows1252.decode(bytes)
        case "utf-8", "utf8":
            return decodeUTF8OrWindows1252(bytes)
        default:
            if let encoding = encoding(name), let string = String(data: Data(bytes), encoding: encoding) {
                return string
            }

            return decodeUTF8OrWindows1252(bytes)
        }
    }

    /// Whether a charset encodes ASCII text with more than one byte per character, so that 7-bit bytes are not ASCII.
    private static func isWide(_ charset: String?) -> Bool {
        guard let charset = charset.map(normalize) else {
            return false
        }

        return charset.hasPrefix("utf-16") || charset.hasPrefix("utf-32") || charset.hasPrefix("ucs-") ||
            charset.hasPrefix("iso-2022") || charset == "utf-7" || charset == "hz-gb-2312"
    }

    private static func decodeUTF8OrWindows1252<Bytes: Collection>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
        return String(bytes: bytes, encoding: .utf8) ?? Windows1252.decode(bytes)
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

    private static func encoding(_ name: String) -> String.Encoding? {
        switch name {
        case "utf-16le": return .utf16LittleEndian
        case "utf-16be": return .utf16BigEndian
        case "utf-16", "ucs-2": return .utf16
        case "utf-32le": return .utf32LittleEndian
        case "utf-32be": return .utf32BigEndian
        case "utf-32": return .utf32
        case "iso-8859-2", "latin2": return .isoLatin2
        case "windows-1250", "cp1250": return .windowsCP1250
        case "windows-1251", "cp1251": return .windowsCP1251
        case "windows-1253", "cp1253": return .windowsCP1253
        case "windows-1254", "cp1254": return .windowsCP1254
        case "shift_jis", "shift-jis", "sjis", "x-sjis", "ms_kanji", "windows-31j", "cp932": return .shiftJIS
        case "euc-jp", "x-euc-jp": return .japaneseEUC
        case "iso-2022-jp": return .iso2022JP
        case "macintosh", "mac", "x-mac-roman": return .macOSRoman
        default:
            #if canImport(Darwin)
            let encoding = CFStringConvertIANACharSetNameToEncoding(name as CFString)
            guard encoding != kCFStringEncodingInvalidId else {
                return nil
            }

            return String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(encoding))
            #else
            return nil
            #endif
        }
    }
}

/// Windows-1252, decoded here rather than by Foundation: swift-corelibs-foundation before Swift 6 decodes bytes 0x80-0x9F
/// wrongly on Linux.
internal enum Windows1252 {
    /// The characters of bytes 0x80-0x9F. The five bytes Windows-1252 leaves undefined (0x81, 0x8D, 0x8F, 0x90 and 0x9D) are read
    /// as ISO 8859-1 reads them, so that every byte decodes.
    private static let high: [UInt16] = [
        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
        0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
    ]

    static func decode<Bytes: Collection>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
        var scalars = String.UnicodeScalarView()
        for byte in bytes {
            if byte >= 0x80 && byte <= 0x9F {
                scalars.append(Unicode.Scalar(high[Int(byte - 0x80)])!)
            } else {
                scalars.append(Unicode.Scalar(byte))
            }
        }

        return String(scalars)
    }
}
