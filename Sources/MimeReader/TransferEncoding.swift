//
//  TransferEncoding.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

/// Decoders for the encodings of [RFC 2045] 6 (Content-Transfer-Encoding), [RFC 2047] 4 (encoded words) and [RFC 2231] 4
/// (extended parameter values). All are lenient: they decode what they can of damaged input rather than failing.
internal enum TransferEncoding {
    /// [RFC 2045] 6.8 Base64. Characters outside the base64 alphabet, such as line breaks, are skipped, and so is padding, so that
    /// unpadded or wrongly padded input still decodes. A final group of two or three characters gives one or two bytes.
    static func decodeBase64<Bytes: Collection>(_ bytes: Bytes) -> [UInt8] where Bytes.Element == UInt8 {
        var output = [UInt8]()
        output.reserveCapacity(bytes.count / 4 * 3)
        var group: UInt32 = 0
        var count = 0
        for byte in bytes {
            let value = base64Values[Int(byte)]
            guard value != 0xFF else {
                continue
            }

            group = group << 6 | UInt32(value)
            count += 1
            if count == 4 {
                output.append(UInt8(truncatingIfNeeded: group >> 16))
                output.append(UInt8(truncatingIfNeeded: group >> 8))
                output.append(UInt8(truncatingIfNeeded: group))
                group = 0
                count = 0
            }
        }

        if count == 2 {
            output.append(UInt8(truncatingIfNeeded: group >> 4))
        } else if count == 3 {
            output.append(UInt8(truncatingIfNeeded: group >> 10))
            output.append(UInt8(truncatingIfNeeded: group >> 2))
        }

        return output
    }

    private static let base64Values: [UInt8] = {
        var values = [UInt8](repeating: 0xFF, count: 256)
        for (index, character) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8.enumerated() {
            values[Int(character)] = UInt8(index)
        }
        // [RFC 4648] 5 base64url, which some writers use.
        values[Int(UInt8(ascii: "-"))] = 62
        values[Int(UInt8(ascii: "_"))] = 63
        return values
    }()

    /// [RFC 2045] 6.7 Quoted-Printable. "=XX" is the byte XX, "=" at the end of a line is a soft line break, and literal
    /// whitespace at the end of a line is removed (rule 3), but not encoded whitespace such as "=20". An "=" that starts
    /// neither is kept, as the RFC recommends.
    static func decodeQuotedPrintable<Bytes: Collection>(_ bytes: Bytes) -> [UInt8] where Bytes.Element == UInt8, Bytes.Index == Int {
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        // Trailing whitespace is removed back to here, but no further: not before the line, or an encoded byte.
        var trimFloor = 0
        var index = bytes.startIndex
        let end = bytes.endIndex
        while index < end {
            let byte = bytes[index]
            switch byte {
            case UInt8(ascii: "="):
                if index + 2 < end, let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                    output.append(high << 4 | low)
                    trimFloor = output.count
                    index += 3
                    continue
                }

                // A soft line break: "=", optional whitespace, then the line ending.
                var next = index + 1
                while next < end && (bytes[next] == UInt8(ascii: " ") || bytes[next] == UInt8(ascii: "\t")) {
                    next += 1
                }
                if next == end {
                    index = end
                    continue
                }
                if bytes[next] == UInt8(ascii: "\r") && next + 1 < end && bytes[next + 1] == UInt8(ascii: "\n") {
                    index = next + 2
                    trimFloor = output.count
                    continue
                }
                if bytes[next] == UInt8(ascii: "\n") || bytes[next] == UInt8(ascii: "\r") {
                    index = next + 1
                    trimFloor = output.count
                    continue
                }

                output.append(byte)
                index += 1
            case UInt8(ascii: "\r"), UInt8(ascii: "\n"):
                while output.count > trimFloor && (output.last == UInt8(ascii: " ") || output.last == UInt8(ascii: "\t")) {
                    output.removeLast()
                }
                output.append(byte)
                index += 1
                if byte == UInt8(ascii: "\n") || index == end || bytes[index] != UInt8(ascii: "\n") {
                    trimFloor = output.count
                }
            default:
                output.append(byte)
                index += 1
            }
        }

        while output.count > trimFloor && (output.last == UInt8(ascii: " ") || output.last == UInt8(ascii: "\t")) {
            output.removeLast()
        }

        return output
    }

    /// [RFC 2047] 4.2 The "Q" encoding: quoted-printable for one encoded word, where "_" is a space.
    static func decodeQ<Bytes: Collection>(_ bytes: Bytes) -> [UInt8] where Bytes.Element == UInt8, Bytes.Index == Int {
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var index = bytes.startIndex
        while index < bytes.endIndex {
            let byte = bytes[index]
            if byte == UInt8(ascii: "_") {
                output.append(UInt8(ascii: " "))
            } else if byte == UInt8(ascii: "="), index + 2 < bytes.endIndex,
                      let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                output.append(high << 4 | low)
                index += 3
                continue
            } else {
                output.append(byte)
            }
            index += 1
        }

        return output
    }

    /// [RFC 2231] 4 "%XX" escapes in an extended parameter value. A "%" that starts no escape is kept.
    static func decodePercent<Bytes: Collection>(_ bytes: Bytes) -> [UInt8] where Bytes.Element == UInt8, Bytes.Index == Int {
        var output = [UInt8]()
        output.reserveCapacity(bytes.count)
        var index = bytes.startIndex
        while index < bytes.endIndex {
            let byte = bytes[index]
            if byte == UInt8(ascii: "%"), index + 2 < bytes.endIndex,
               let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                output.append(high << 4 | low)
                index += 3
            } else {
                output.append(byte)
                index += 1
            }
        }

        return output
    }

    static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
        default: return nil
        }
    }
}
