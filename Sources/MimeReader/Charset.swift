//
//  Charset.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation
#if canImport(Glibc)
import Glibc
#elseif MIMEREADER_ICONV
import Darwin
#endif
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
            if let encoding = unicodeEncoding(name) {
                return String(data: Data(bytes), encoding: encoding) ?? decodeUTF8OrWindows1252(bytes)
            }

            #if canImport(Glibc) || MIMEREADER_ICONV
            if let string = Iconv.decode(Array(bytes), from: iconvName(name)) {
                return string
            }
            #else
            if let encoding = encoding(name), let string = String(data: Data(bytes), encoding: encoding) {
                return string
            }
            #endif

            return decodeUTF8OrWindows1252(bytes)
        }
    }

    /// The UTF-16 and UTF-32 charsets, which Foundation decodes on every platform.
    private static func unicodeEncoding(_ name: String) -> String.Encoding? {
        switch name {
        case "utf-16le": return .utf16LittleEndian
        case "utf-16be": return .utf16BigEndian
        case "utf-16", "ucs-2": return .utf16
        case "utf-32le": return .utf32LittleEndian
        case "utf-32be": return .utf32BigEndian
        case "utf-32": return .utf32
        default: return nil
        }
    }

    #if canImport(Glibc) || MIMEREADER_ICONV
    /// iconv's name for a charset whose MIME name or alias it may not know. iconv knows the IANA names themselves, such as
    /// "windows-1251", "koi8-r" and "iso-2022-jp", in any case.
    private static func iconvName(_ name: String) -> String {
        switch name {
        case "latin2": return "ISO-8859-2"
        case "cp1250", "cp1251", "cp1253", "cp1254": return name.uppercased()
        case "shift-jis", "sjis", "x-sjis", "ms_kanji": return "SHIFT_JIS"
        case "windows-31j": return "CP932"
        case "x-euc-jp": return "EUC-JP"
        case "mac", "x-mac-roman": return "MACINTOSH"
        default: return name
        }
    }
    #endif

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

    #if !(canImport(Glibc) || MIMEREADER_ICONV)
    private static func encoding(_ name: String) -> String.Encoding? {
        switch name {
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
    #endif
}

#if canImport(Glibc) || MIMEREADER_ICONV
/// The C library's iconv, which decodes many more charsets than swift-corelibs-foundation does on Linux: Swift 6.0's
/// decodes none of the Windows code pages but 1252.
internal enum Iconv {
    /// Whether iconv_open succeeded: it returns (iconv_t)-1 if it doesn't know an encoding. iconv_t is a raw pointer in
    /// Glibc and an opaque one in Darwin, so this compares its bits.
    private static func isOpen<Converter>(_ converter: Converter) -> Bool {
        let bits = unsafeBitCast(converter, to: Int.self)
        return bits != 0 && bits != -1
    }

    /// The bytes decoded from the charset iconv calls `name`, or nil if iconv doesn't know it or the bytes aren't valid in it.
    static func decode(_ bytes: [UInt8], from name: String) -> String? {
        if bytes.isEmpty {
            return ""
        }

        let converter = iconv_open("UTF-8", name)
        guard isOpen(converter) else {
            return nil
        }
        defer { iconv_close(converter) }

        var input = bytes.map { CChar(bitPattern: $0) }
        // A byte, or two bytes of a double-byte charset, is at most three bytes of UTF-8; shift sequences add none.
        var output = [CChar](repeating: 0, count: bytes.count * 4 + 16)
        var inputLeft = input.count
        var outputLeft = output.count
        let capacity = output.count
        let failed: Bool = input.withUnsafeMutableBufferPointer { source in
            output.withUnsafeMutableBufferPointer { destination in
                var inputPointer: UnsafeMutablePointer<CChar>? = source.baseAddress
                var outputPointer: UnsafeMutablePointer<CChar>? = destination.baseAddress
                if iconv(converter, &inputPointer, &inputLeft, &outputPointer, &outputLeft) == -1 {
                    return true
                }
                // Ends any shift sequence, as stateful charsets such as ISO-2022-JP need.
                return iconv(converter, nil, nil, &outputPointer, &outputLeft) == -1
            }
        }
        guard !failed else {
            return nil
        }

        return String(decoding: output[0 ..< capacity - outputLeft].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
#endif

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
