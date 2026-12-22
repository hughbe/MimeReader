//
//  MimeWriter.swift
//  MimeReader
//

import Foundation

/// A MIME entity to write ([RFC 2045], [RFC 2046]): a message, or one of its parts.
///
/// ```swift
/// let body = MimePart(alternatives: [.text("Hello"), .html("<p>Hello</p>")])
/// var message = MimePart(mixed: [body, .attachment(pdf, name: "Report.pdf", type: "application/pdf")])
/// message.headers = [
///     MimeHeader(name: "From", addresses: [MailAddress(name: "Anna Smith", address: "anna@example.com")]),
///     MimeHeader(name: "Subject", text: "Quarterly report"),
///     MimeHeader(name: "Date", date: Date()),
/// ]
/// try message.messageData().write(to: url)
/// ```
///
/// The output is ASCII unless a header's `rawValue` or an ``Content-swift.enum/entity(_:)`` has other bytes in it. Lines end with
/// CR LF. The same part always gives the same bytes.
public struct MimePart: Sendable {
    public enum Content: Sendable {
        /// Text, written in UTF-8 with CR LF line endings.
        case text(String)
        /// A file's bytes, written as base64.
        case data(Data)
        /// The parts of a multipart entity.
        case parts([MimePart])
        /// A whole message, for message/rfc822. It's written as it is, since [RFC 2046] 5.2.1 doesn't let it be encoded.
        case message(Data)
        /// An entity that is already MIME, with its own Content-Type and other content fields, written as it is. A signed
        /// entity has to be written this way for its signature to stay valid. The part's `contentType` isn't used.
        case entity(Data)
    }

    /// The part's type. A multipart type's boundary is chosen by the writer, and so is the charset of text.
    public var contentType: MimeContentType
    /// The other header fields, in order. MIME-Version and Content-Transfer-Encoding are the writer's to add, so any here are
    /// left out, and so is Content-Type.
    public var headers: [MimeHeader]
    public var content: Content

    public init(contentType: MimeContentType, headers: [MimeHeader] = [], content: Content) {
        self.contentType = contentType
        self.headers = headers
        self.content = content
    }

    /// A text/plain part.
    public static func text(_ text: String) -> MimePart {
        return MimePart(contentType: MimeContentType(type: "text", subtype: "plain"), content: .text(text))
    }

    /// A text/html part.
    public static func html(_ html: String) -> MimePart {
        return MimePart(contentType: MimeContentType(type: "text", subtype: "html"), content: .text(html))
    }

    /// A file. `type` is its media type, such as "image/png"; one that can't be read is written as application/octet-stream.
    /// A file with a `contentId` can be shown in an HTML body, as "cid:" and the ID, and `isInline` says that it is.
    public static func attachment(_ data: Data, name: String?, type: String? = nil, contentId: String? = nil, isInline: Bool = false) -> MimePart {
        var contentType = type.flatMap(MimeContentType.init(headerValue:)) ?? MimeContentType(type: "application", subtype: "octet-stream")
        if contentType.isMultipart || contentType.type.lowercased() == "message" {
            // These can't be written as base64 ([RFC 2045] 6.4).
            contentType = MimeContentType(type: "application", subtype: "octet-stream")
        }
        return MimePart(contentType: contentType, headers: attachmentHeaders(name: name, contentId: contentId, isInline: isInline), content: .data(data))
    }

    /// An attached message, given as the bytes of an .eml file.
    public static func attachedMessage(_ message: Data, name: String?) -> MimePart {
        return MimePart(contentType: MimeContentType(type: "message", subtype: "rfc822"),
                        headers: attachmentHeaders(name: name, contentId: nil, isInline: false), content: .message(message))
    }

    private static func attachmentHeaders(name: String?, contentId: String?, isInline: Bool) -> [MimeHeader] {
        let disposition = MimeContentDisposition(type: isInline ? "inline" : "attachment", parameters: name.map { ["filename": $0] } ?? [:])
        var headers = [MimeHeader(name: "Content-Disposition", rawValue: disposition.headerValue)]
        if let contentId {
            headers.append(MimeHeader(name: "Content-ID", rawValue: "<\(contentId)>"))
        }
        return headers
    }

    /// The same content in several formats, the plainest first ([RFC 2046] 5.1.4). One part is returned as it is.
    public init(alternatives parts: [MimePart]) {
        self.init(multipart: "alternative", parts)
    }

    /// An HTML part and the images in it ([RFC 2387]). One part is returned as it is.
    public init(related parts: [MimePart]) {
        self.init(multipart: "related", parts)
        if parts.count > 1 {
            contentType = MimeContentType(type: "multipart", subtype: "related", parameters: ["type": parts[0].contentType.mimeType])
        }
    }

    /// A body and its attachments ([RFC 2046] 5.1.3). One part is returned as it is.
    public init(mixed parts: [MimePart]) {
        self.init(multipart: "mixed", parts)
    }

    private init(multipart subtype: String, _ parts: [MimePart]) {
        if parts.count == 1 {
            self = parts[0]
        } else {
            self.init(contentType: MimeContentType(type: "multipart", subtype: subtype), content: .parts(parts))
        }
    }

    // MARK: Writing

    /// The bytes of a message, as in an .eml file: the part with a MIME-Version field.
    public func messageData() -> Data {
        return data(isMessage: true)
    }

    /// The bytes of the part, as they are between the boundaries of a multipart entity.
    public func data() -> Data {
        return data(isMessage: false)
    }

    private static let ownFields: Set<String> = ["mime-version", "content-type", "content-transfer-encoding"]

    private func data(isMessage: Bool) -> Data {
        var output = Data()
        for header in headers where !MimePart.ownFields.contains(header.name.lowercased()) {
            output.append(header.line)
        }
        if isMessage {
            output.append(MimeHeader(name: "MIME-Version", rawValue: "1.0").line)
        }

        func finishHeader(_ type: MimeContentType, encoding: String?) {
            output.append(MimeHeader(name: "Content-Type", rawValue: type.headerValue).line)
            if let encoding {
                output.append(MimeHeader(name: "Content-Transfer-Encoding", rawValue: encoding).line)
            }
            output.append(contentsOf: MimePart.lineBreak)
        }

        switch content {
        case let .entity(data):
            output.append(data)
        case let .message(data):
            finishHeader(contentType, encoding: TransferEncoding.isSevenBit(data) ? nil : "8bit")
            output.append(data)
        case let .data(data):
            finishHeader(contentType, encoding: "base64")
            output.append(TransferEncoding.encodeBase64(data))
        case let .text(text):
            let bytes = TransferEncoding.withNetworkLineBreaks(text)
            var parameters = contentType.parameters
            let encoding: String?
            let body: Data
            if TransferEncoding.isSevenBit(bytes) {
                parameters["charset"] = "us-ascii"
                (encoding, body) = (nil, bytes)
            } else {
                parameters["charset"] = "utf-8"
                // Quoted-printable stays readable, and is shorter while fewer than about a sixth of the bytes need quoting.
                let quoted = bytes.reduce(0) { $0 + ($1 >= 0x80 ? 1 : 0) }
                if quoted * 6 <= bytes.count {
                    (encoding, body) = ("quoted-printable", TransferEncoding.encodeQuotedPrintable(bytes))
                } else {
                    (encoding, body) = ("base64", TransferEncoding.encodeBase64(bytes))
                }
            }
            finishHeader(MimeContentType(type: contentType.type, subtype: contentType.subtype, parameters: parameters), encoding: encoding)
            output.append(body)
        case let .parts(parts):
            let written = parts.map { $0.data() }
            let boundary = MimePart.boundary(notIn: written)
            var parameters = contentType.parameters
            parameters["boundary"] = boundary
            finishHeader(MimeContentType(type: contentType.type, subtype: contentType.subtype, parameters: parameters),
                         encoding: written.allSatisfy(TransferEncoding.isSevenBit) ? nil : "8bit")
            output.reserveCapacity(output.count + written.reduce(0) { $0 + $1.count + 80 })
            for part in written {
                output.append(contentsOf: "--\(boundary)\r\n".utf8)
                output.append(part)
                output.append(contentsOf: MimePart.lineBreak)
            }
            output.append(contentsOf: "--\(boundary)--\r\n".utf8)
        }
        return output
    }

    private static let lineBreak: [UInt8] = [0x0D, 0x0A]

    /// A boundary that no part has in it ([RFC 2046] 5.1.1). "=_" can't be in base64 or quoted-printable text, so only a nested
    /// multipart entity or message, or 7-bit text about MIME, can have one like it.
    private static func boundary(notIn parts: [Data]) -> String {
        var number = 1
        while true {
            let boundary = "=_Part_\(number)_="
            let bytes = Data(boundary.utf8)
            if !parts.contains(where: { $0.range(of: bytes) != nil }) {
                return boundary
            }
            number += 1
        }
    }
}

// MARK: - Header fields

public extension MimeHeader {
    /// A field whose value is text, such as Subject. Text that isn't ASCII is written as encoded words ([RFC 2047]).
    init(name: String, text: String) {
        self.init(name: name, rawValue: EncodedWords.encode(text))
    }

    /// A field that lists mailboxes, such as To.
    init(name: String, addresses: [MailAddress]) {
        self.init(name: name, rawValue: addresses.map(\.headerValue).filter { !$0.isEmpty }.joined(separator: ", "))
    }

    /// A field whose value is a date, such as Date, written in UTC ([RFC 5322] 3.3).
    init(name: String, date: Date) {
        self.init(name: name, rawValue: MimeDate.format(date))
    }

    /// The field as it's written, with its line ending. A value longer than a line is folded at spaces ([RFC 5322] 2.2.3). One
    /// that's folded already keeps its lines. Any other line break would end the field early, so it's written as a space.
    internal var line: Data {
        var value = rawValue
        if value.utf8.contains(where: { $0 == 0x0D || $0 == 0x0A }) {
            let lines = value.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
                .split(separator: "\n", omittingEmptySubsequences: true)
            if lines.dropFirst().allSatisfy({ $0.first == " " || $0.first == "\t" }) {
                return Data("\(name): \(lines.joined(separator: "\r\n"))\r\n".utf8)
            }
            value = lines.joined(separator: " ")
        }

        var output = "\(name):"
        var length = output.utf8.count
        var isFirst = true
        for word in value.split(separator: " ", omittingEmptySubsequences: true) {
            // The first word stays on the field's line: a line with only the name would be folded to nothing by some programs.
            if !isFirst, length + 1 + word.utf8.count > 78 {
                output += "\r\n"
                length = 0
            }
            output += " " + word
            length += 1 + word.utf8.count
            isFirst = false
        }
        return Data((output + "\r\n").utf8)
    }
}

public extension MailAddress {
    /// The mailbox as a header field has it, such as `Anna Smith <anna@example.com>`. A name with punctuation in it is quoted, and
    /// one that isn't ASCII is written as encoded words. A mailbox with only a name is written as an empty group, `Anna Smith:;`,
    /// since [RFC 5322] 3.4 has no other way to write a name without an address.
    var headerValue: String {
        // An address can't have spaces, line breaks or angle brackets in it, which would change what the field says.
        let address = self.address.map { String($0.unicodeScalars.filter { $0.value > 0x20 && $0 != "<" && $0 != ">" && $0 != "," && $0.value != 0x7F }) }
        guard let name, !name.isEmpty, name != self.address else {
            return address ?? ""
        }
        let phrase = MailAddress.phrase(name)
        guard let address, !address.isEmpty else {
            return phrase + ":;"
        }
        return "\(phrase) <\(address)>"
    }

    private static func phrase(_ name: String) -> String {
        guard name.utf8.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) else {
            return EncodedWords.encode(name, alwaysEncoding: true)
        }
        let plain = name.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "_"), UInt8(ascii: "'"):
                return true
            default:
                return false
            }
        }
        return plain ? name : MimeContentType.quoted(name)
    }
}

public extension MimeContentType {
    /// The type as a Content-Type field has it, with its parameters in order of name. A value that isn't ASCII is written in
    /// UTF-8 as [RFC 2231] 4 describes.
    var headerValue: String {
        return mimeType + MimeContentType.write(parameters)
    }

    internal static func write(_ parameters: [String: String]) -> String {
        return parameters.sorted { $0.key < $1.key }.map { name, value in
            if value.utf8.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) {
                return "; \(name)=" + (isToken(value) ? value : quoted(value))
            }
            return "; \(name)*=UTF-8''" + TransferEncoding.encodePercent(value)
        }.joined()
    }

    /// [RFC 2045] 5.1
    private static func isToken(_ value: String) -> Bool {
        let special = Set(#"()<>@,;:\"/[]?="#.utf8)
        return !value.isEmpty && value.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F && !special.contains($0) }
    }

    /// [RFC 5322] 3.2.4 A quoted string.
    internal static func quoted(_ value: String) -> String {
        return "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}

public extension MimeContentDisposition {
    /// The disposition as a Content-Disposition field has it, as ``MimeContentType/headerValue`` describes.
    var headerValue: String {
        return type + MimeContentType.write(parameters)
    }
}

// MARK: - Encoding

extension EncodedWords {
    /// `text` as a header field's value: unchanged if it's ASCII, or else as base64 encoded words in UTF-8 of at most 75 characters
    /// ([RFC 2047] 2), none of which splits a character. ASCII text that has "=?" in it is encoded too, so it isn't decoded as an
    /// encoded word when it's read, and so is text whose spaces folding would change.
    static func encode(_ text: String, alwaysEncoding: Bool = false) -> String {
        let isPlain = text.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7F } && !text.contains("=?") && !text.contains("  ")
            && text.first != " " && text.last != " " && !text.utf8.split(separator: 0x20).contains { $0.count > 900 }
        if isPlain && !alwaysEncoding {
            return text
        }

        // "=?UTF-8?B?" and "?=" leave 63 characters, which is 45 bytes of text.
        var words: [String] = []
        var chunk: [UInt8] = []
        func finish() {
            words.append("=?UTF-8?B?" + Data(chunk).base64EncodedString() + "?=")
            chunk.removeAll(keepingCapacity: true)
        }
        for scalar in text.unicodeScalars {
            let bytes = Array(String(scalar).utf8)
            if chunk.count + bytes.count > 45 {
                finish()
            }
            chunk += bytes
        }
        if !chunk.isEmpty {
            finish()
        }
        return words.joined(separator: " ")
    }
}

extension TransferEncoding {
    /// Whether bytes can be sent without an encoding ([RFC 2045] 2.7): ASCII without NULs, in lines of at most 998 characters
    /// that each end with CR LF.
    static func isSevenBit(_ data: Data) -> Bool {
        return data.withUnsafeBytes { bytes in
            var lineLength = 0
            var previous: UInt8 = 0
            for byte in bytes {
                if byte == 0x0A {
                    guard previous == 0x0D else {
                        return false
                    }
                    lineLength = 0
                } else {
                    guard previous != 0x0D, byte != 0, byte < 0x80 else {
                        return false
                    }
                    lineLength += 1
                    // The CR is counted here, so 999.
                    if lineLength > 999 {
                        return false
                    }
                }
                previous = byte
            }
            return previous != 0x0D
        }
    }

    /// The text in UTF-8, with every line ending as CR LF.
    static func withNetworkLineBreaks(_ text: String) -> Data {
        var text = text
        return text.withUTF8 { bytes in
            var output = Data(capacity: bytes.count + bytes.count / 40)
            var start = 0
            var index = 0
            while index < bytes.count {
                let byte = bytes[index]
                guard byte == 0x0D || byte == 0x0A else {
                    index += 1
                    continue
                }
                output.append(UnsafeBufferPointer(rebasing: bytes[start..<index]))
                output.append(contentsOf: [0x0D, 0x0A])
                index += byte == 0x0D && index + 1 < bytes.count && bytes[index + 1] == 0x0A ? 2 : 1
                start = index
            }
            output.append(UnsafeBufferPointer(rebasing: bytes[start...]))
            return output
        }
    }

    /// [RFC 2045] 6.8, in lines of 76 characters.
    static func encodeBase64(_ data: Data) -> Data {
        return data.base64EncodedData(options: [.lineLength76Characters, .endLineWithCarriageReturn, .endLineWithLineFeed])
    }

    private static let hexDigits = Array("0123456789ABCDEF".utf8)

    /// [RFC 2045] 6.7. The bytes' CR LF line endings are kept, and lines are broken so that none is longer than 76 characters.
    static func encodeQuotedPrintable(_ data: Data) -> Data {
        return data.withUnsafeBytes { bytes in
            var output = [UInt8]()
            output.reserveCapacity(bytes.count + bytes.count / 4)
            var lineLength = 0
            var index = 0
            while index < bytes.count {
                let byte = bytes[index]
                let isLineEnd = { (at: Int) in at >= bytes.count || (bytes[at] == 0x0D && at + 1 < bytes.count && bytes[at + 1] == 0x0A) }
                if byte == 0x0D, isLineEnd(index) {
                    output += [0x0D, 0x0A]
                    lineLength = 0
                    index += 2
                    continue
                }

                // A space at the end of a line would be removed on the way, so it's quoted.
                let isSpace = byte == 0x20 || byte == 0x09
                let isLiteral = isSpace ? !isLineEnd(index + 1) : byte > 0x20 && byte < 0x7F && byte != UInt8(ascii: "=")
                let width = isLiteral ? 1 : 3
                if lineLength + width > 75 {
                    output += [UInt8(ascii: "="), 0x0D, 0x0A]
                    lineLength = 0
                }
                if isLiteral {
                    output.append(byte)
                } else {
                    output += [UInt8(ascii: "="), hexDigits[Int(byte >> 4)], hexDigits[Int(byte & 15)]]
                }
                lineLength += width
                index += 1
            }
            return Data(output)
        }
    }

    /// [RFC 2231] 4 The text in UTF-8, with everything but letters, digits and a few marks as "%XX".
    static func encodePercent(_ text: String) -> String {
        var output = [UInt8]()
        for byte in text.utf8 {
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "-"), UInt8(ascii: "."), UInt8(ascii: "_"):
                output.append(byte)
            default:
                output += [UInt8(ascii: "%"), hexDigits[Int(byte >> 4)], hexDigits[Int(byte & 15)]]
            }
        }
        return String(decoding: output, as: UTF8.self)
    }
}

extension MimeDate {
    /// [RFC 5322] 3.3 A date and time in UTC, such as "Tue, 22 Dec 2026 11:32:05 +0000".
    static func format(_ date: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let parts = calendar.dateComponents([.year, .month, .day, .weekday, .hour, .minute, .second], from: date)
        let days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        func pad(_ value: Int?, _ width: Int = 2) -> String {
            let text = String(value ?? 0)
            return String(repeating: "0", count: max(0, width - text.count)) + text
        }
        return "\(days[(parts.weekday ?? 1) - 1]), \(pad(parts.day)) \(months[(parts.month ?? 1) - 1]) \(pad(parts.year, 4)) "
            + "\(pad(parts.hour)):\(pad(parts.minute)):\(pad(parts.second)) +0000"
    }
}
