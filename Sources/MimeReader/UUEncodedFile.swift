//
//  UUEncodedFile.swift
//  MimeReader
//

import Foundation

/// A file written into a plain-text body with uuencode, as mail programs and Usenet did before MIME attachments: a
/// `begin 644 name` line, lines of encoded data, and an `end` line ([POSIX uuencode]). The base64 form that `uuencode -m`
/// writes, from `begin-base64 644 name` to `====`, is read too.
///
/// [POSIX uuencode]: https://pubs.opengroup.org/onlinepubs/9799919799/utilities/uuencode.html
public struct UUEncodedFile: Sendable, Hashable {
    /// The file name on the begin line.
    public var name: String
    /// The Unix permissions on the begin line, in octal, such as "644".
    public var mode: String
    /// The decoded file.
    public var data: Data
    /// Whether the file was in the base64 form.
    public var isBase64: Bool

    public init(name: String, mode: String, data: Data, isBase64: Bool) {
        self.name = name
        self.mode = mode
        self.data = data
        self.isBase64 = isBase64
    }

    /// The uuencoded files in a piece of text, and the text without them. A block with no end line, or with a line that
    /// can't be decoded, is left in the text.
    public static func extract(from text: String) -> (text: String, files: [UUEncodedFile]) {
        var bytes = Array(text.utf8)
        guard contains(bytes, "begin") else {
            return (text, [])
        }

        // The start and end (after its line break) of each line.
        var lines: [Range<Int>] = []
        var start = 0
        for index in bytes.indices where bytes[index] == 0x0A {
            lines.append(start..<(index + 1))
            start = index + 1
        }
        if start < bytes.count {
            lines.append(start..<bytes.count)
        }

        var files: [UUEncodedFile] = []
        var removed: [Range<Int>] = []
        var index = 0
        while index < lines.count {
            let line = content(of: lines[index], in: bytes)
            guard line.count > 6, bytes[line.lowerBound] == UInt8(ascii: "b"),
                  let (mode, name, isBase64) = beginLine(bytes[line]),
                  let (data, end) = isBase64 ? decodeBase64(lines, from: index + 1, in: bytes) : decode(lines, from: index + 1, in: bytes) else {
                index += 1
                continue
            }
            files.append(UUEncodedFile(name: name, mode: mode, data: data, isBase64: isBase64))
            removed.append(lines[index].lowerBound..<lines[end].upperBound)
            index = end + 1
        }
        guard !files.isEmpty else {
            return (text, [])
        }

        for range in removed.reversed() {
            bytes.removeSubrange(range)
        }
        return (String(decoding: bytes, as: UTF8.self), files)
    }

    private static func contains(_ bytes: [UInt8], _ word: String) -> Bool {
        let word = Array(word.utf8)
        guard bytes.count >= word.count else {
            return false
        }
        var index = 0
        while index <= bytes.count - word.count {
            if bytes[index] == word[0], bytes[index..<(index + word.count)].elementsEqual(word) {
                return true
            }
            index += 1
        }
        return false
    }

    /// A line without its line break.
    private static func content(of line: Range<Int>, in bytes: [UInt8]) -> Range<Int> {
        var end = line.upperBound
        while end > line.lowerBound, bytes[end - 1] == 0x0A || bytes[end - 1] == 0x0D {
            end -= 1
        }
        return line.lowerBound..<end
    }

    /// Whether a line, without spaces at its ends, is `word`.
    private static func isLine(_ line: ArraySlice<UInt8>, _ word: String) -> Bool {
        var trimmed = line
        while let first = trimmed.first, first == 0x20 || first == 0x09 {
            trimmed = trimmed.dropFirst()
        }
        while let last = trimmed.last, last == 0x20 || last == 0x09 {
            trimmed = trimmed.dropLast()
        }
        return trimmed.elementsEqual(word.utf8)
    }

    /// The mode and name on a `begin 644 name` or `begin-base64 644 name` line.
    private static func beginLine(_ line: ArraySlice<UInt8>) -> (mode: String, name: String, isBase64: Bool)? {
        let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespaces)
        let isBase64 = text.hasPrefix("begin-base64 ")
        guard isBase64 || text.hasPrefix("begin ") else {
            return nil
        }
        let fields = text.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard fields.count == 3, (3...4).contains(fields[1].count), fields[1].allSatisfy({ ("0"..."7").contains($0) }) else {
            return nil
        }
        let name = fields[2].trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else {
            return nil
        }
        return (String(fields[1]), name, isBase64)
    }

    /// The data in the lines after a begin line, and the index of the end line.
    private static func decode(_ lines: [Range<Int>], from start: Int, in bytes: [UInt8]) -> (Data, Int)? {
        var data = [UInt8]()
        for index in start..<lines.count {
            let line = content(of: lines[index], in: bytes)
            if isLine(bytes[line], "end") {
                return (Data(data), index)
            }
            guard !line.isEmpty else {
                continue
            }

            // The first character gives the number of bytes on the line. The line with 0 comes before "end".
            let length = Int((bytes[line.lowerBound] &- 0x20) & 0x3F)
            if length == 0 {
                continue
            }
            // Each group of 4 characters holds 3 bytes. A space and a backquote both stand for 0, and a mail server may
            // have removed spaces from the end of the line, so a missing character is 0 too.
            func value(_ offset: Int) -> UInt8 {
                let position = line.lowerBound + offset
                return position < line.upperBound ? (bytes[position] &- 0x20) & 0x3F : 0
            }
            // A line longer than its length allows isn't uuencoded data.
            guard line.count <= (length + 2) / 3 * 4 + 2 else {
                return nil
            }
            var written = 0
            var offset = 1
            while written < length {
                let (a, b, c, d) = (value(offset), value(offset + 1), value(offset + 2), value(offset + 3))
                data.append(a << 2 | b >> 4)
                if written + 1 < length {
                    data.append(b << 4 | c >> 2)
                }
                if written + 2 < length {
                    data.append(c << 6 | d)
                }
                written += 3
                offset += 4
            }
        }
        return nil
    }

    /// The data in the lines after a `begin-base64` line, and the index of the `====` line.
    private static func decodeBase64(_ lines: [Range<Int>], from start: Int, in bytes: [UInt8]) -> (Data, Int)? {
        var encoded = [UInt8]()
        for index in start..<lines.count {
            let line = content(of: lines[index], in: bytes)
            if isLine(bytes[line], "====") {
                return Data(base64Encoded: Data(encoded)).map { ($0, index) }
            }
            encoded.append(contentsOf: bytes[line].filter { $0 != 0x20 && $0 != 0x09 })
        }
        return nil
    }
}

extension MimeEntity {
    /// The files written into the text body with uuencode, and the text body without them. Nil if there is no text body.
    public var textBodyAndUUEncodedFiles: (text: String, files: [UUEncodedFile])? {
        return textBody.map(UUEncodedFile.extract(from:))
    }
}
