//
//  MimeEntity.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import CodePages
import Foundation

/// A MIME entity ([RFC 2045] 2.4): a message, or one part of a multipart message, with its headers and body.
///
/// Reading never fails: like mail readers, it reads what it can of damaged input and records what it worked around in
/// `issues`. All entities of a message share one copy of the input, and reading copies nothing else; bodies are decoded when
/// asked for.
public struct MimeEntity: Sendable {
    /// The input that the message was read from, shared by all its entities.
    private let input: [UInt8]

    /// The entity's position in the input: its header section, the blank line, and its body.
    public let sourceRange: Range<Int>
    /// The body's position in the input.
    public let bodyRange: Range<Int>
    /// The header fields, in order.
    public let headers: [MimeHeader]
    /// The media type: Content-Type, or the default if it is missing or unreadable.
    public let contentType: MimeContentType
    /// The parts of a multipart entity, in order. Empty for other entities.
    public let parts: [MimeEntity]
    /// What was malformed in this entity, not counting its parts. `allIssues` includes them.
    public let issues: [MimeIssue]

    private let preambleRange: Range<Int>?
    private let epilogueRange: Range<Int>?

    /// The deepest multipart nesting that is followed.
    private static let maximumDepth = 64

    /// Reads a message.
    public init(data: Data) {
        self.init(bytes: [UInt8](data))
    }

    /// Reads a message.
    public init(bytes: [UInt8]) {
        self.init(input: bytes, range: 0..<bytes.count, depth: 0, defaultType: .defaultType)
    }

    private init(input: [UInt8], range: Range<Int>, depth: Int, defaultType: MimeContentType) {
        self.input = input
        self.sourceRange = range

        var issues = [MimeIssue]()
        let (headers, bodyStart) = MimeEntity.readHeaders(input, range: range, isTopLevel: depth == 0, issues: &issues)
        self.headers = headers
        self.bodyRange = bodyStart..<range.upperBound

        var contentType = defaultType
        if let header = headers.first(where: { $0.name.caseInsensitiveEquals("Content-Type") }) {
            if let parsed = MimeContentType(headerValue: header.rawValue) {
                contentType = parsed
            } else {
                issues.append(.invalidContentType(header.rawValue))
            }
        }
        self.contentType = contentType

        var parts = [MimeEntity]()
        var preambleRange: Range<Int>?
        var epilogueRange: Range<Int>?
        if contentType.isMultipart {
            if let boundary = contentType.boundary, !boundary.isEmpty {
                if depth < MimeEntity.maximumDepth {
                    let split = MimeEntity.split(input, body: bodyStart..<range.upperBound, boundary: Array(("--" + boundary).utf8))
                    let partType: MimeContentType = contentType.subtype == "digest" ? .digestPartDefaultType : .defaultType
                    parts = split.parts.map { MimeEntity(input: input, range: $0, depth: depth + 1, defaultType: partType) }
                    preambleRange = split.preamble
                    epilogueRange = split.epilogue
                    if split.parts.isEmpty {
                        issues.append(.noParts(boundary: boundary))
                    } else if split.epilogue == nil {
                        issues.append(.missingCloseDelimiter(boundary: boundary))
                    }
                } else {
                    issues.append(.nestingTooDeep)
                }
            } else {
                issues.append(.missingBoundary)
            }
        }
        self.parts = parts
        self.preambleRange = preambleRange
        self.epilogueRange = epilogueRange
        self.issues = issues
    }

    // MARK: - Bytes

    /// The entity as it appears in the input: its header section, the blank line, and its body.
    public var source: Data {
        return Data(input[sourceRange])
    }

    /// The body as it appears in the input, still transfer-encoded. For a multipart entity, this includes its parts.
    public var body: Data {
        return Data(input[bodyRange])
    }

    /// The body's bytes, without copying them.
    func withBodyBytes<Result>(_ read: (UnsafeBufferPointer<UInt8>) throws -> Result) rethrows -> Result {
        return try input.withUnsafeBufferPointer { try read(UnsafeBufferPointer(rebasing: $0[bodyRange])) }
    }

    /// [RFC 2046] 5.1.1 The text of a multipart body before its first part, which readers do not show.
    public var preamble: Data? {
        return preambleRange.map { Data(input[$0]) }
    }

    /// [RFC 2046] 5.1.1 The text of a multipart body after its close delimiter, which readers do not show.
    public var epilogue: Data? {
        return epilogueRange.map { Data(input[$0]) }
    }

    /// [RFC 2045] 6 The Content-Transfer-Encoding, lowercased. Nil if the header is missing, which means "7bit".
    public var contentTransferEncoding: String? {
        return header("Content-Transfer-Encoding").map { HeaderParameters.parse($0).value }
    }

    /// The body with its Content-Transfer-Encoding (base64 or quoted-printable) decoded. Decoded each time it is asked for.
    public var decodedBody: Data {
        return Data(decodedBodyBytes)
    }

    private var decodedBodyBytes: [UInt8] {
        let body = input[bodyRange]
        // [RFC 2045] 6.4 A multipart entity's encoding can only be 7bit, 8bit or binary.
        guard !contentType.isMultipart else {
            return Array(body)
        }

        switch contentTransferEncoding {
        case "base64"?:
            return TransferEncoding.decodeBase64(body)
        case "quoted-printable"?:
            return TransferEncoding.decodeQuotedPrintable(body)
        default:
            return Array(body)
        }
    }

    /// The decoded body as text, in its charset parameter. Nil for a multipart entity.
    ///
    /// Text that is not valid in its charset, or in an unknown one, is read as UTF-8 if it is valid UTF-8, and as Windows-1252
    /// otherwise. US-ASCII and ISO-8859-1 are read as Windows-1252, as mail readers read them.
    public var text: String? {
        guard !contentType.isMultipart else {
            return nil
        }

        return CodePages.decodeLeniently(decodedBodyBytes, charset: contentType.charset ?? "us-ascii")
    }

    // MARK: - Headers

    /// The decoded value of the first header field with this name, in any case.
    public func header(_ name: String) -> String? {
        return headers.first { $0.name.caseInsensitiveEquals(name) }?.value
    }

    /// The header fields with this name, in any case, in order.
    public func headers(named name: String) -> [MimeHeader] {
        return headers.filter { $0.name.caseInsensitiveEquals(name) }
    }

    /// [RFC 2183] Content-Disposition.
    public var contentDisposition: MimeContentDisposition? {
        return headers.first { $0.name.caseInsensitiveEquals("Content-Disposition") }
            .flatMap { MimeContentDisposition(headerValue: $0.rawValue) }
    }

    /// The filename: Content-Disposition's filename parameter, or else Content-Type's name parameter, which older writers use.
    public var filename: String? {
        return contentDisposition?.filename ?? contentType["name"]
    }

    /// [RFC 2045] 7 Content-ID, without its angle brackets.
    public var contentId: String? {
        return header("Content-ID").map(MimeEntity.unbracket)
    }

    /// [RFC 2557] Content-Location.
    public var contentLocation: String? {
        return header("Content-Location")?.trimmingCharacters(in: .whitespaces)
    }

    /// Content-Base, from [RFC 2110], which [RFC 2557] replaced but some writers still use.
    public var contentBase: String? {
        return header("Content-Base")?.trimmingCharacters(in: .whitespaces)
    }

    /// [RFC 2557] 5 The base that URLs in this entity's body resolve against, when the body does not give its own (such as with
    /// an HTML <base> element): Content-Base, or else Content-Location.
    public var baseURL: String? {
        return contentBase ?? contentLocation
    }

    /// Whether this is an attachment: its disposition is "attachment", or it has a filename and no disposition.
    public var isAttachment: Bool {
        if let disposition = contentDisposition {
            return disposition.isAttachment
        }

        return filename != nil
    }

    /// [RFC 5322] 3.6.5 Subject.
    public var subject: String? {
        return header("Subject")
    }

    /// [RFC 5322] 3.6.1 Date. Nil if it is missing or cannot be read.
    public var date: Date? {
        return header("Date").flatMap(MimeDate.parse)
    }

    /// [RFC 5322] 3.6.4 Message-ID, without its angle brackets.
    public var messageId: String? {
        return header("Message-ID").map(MimeEntity.unbracket)
    }

    // MARK: - Structure

    /// A message/rfc822 or message/global entity's body, read as a message.
    public var embeddedMessage: MimeEntity? {
        guard contentType.type == "message", contentType.subtype == "rfc822" || contentType.subtype == "global" else {
            return nil
        }

        return MimeEntity(bytes: decodedBodyBytes)
    }

    /// [RFC 1847] 2.1 A multipart/signed entity's content and signature.
    public var signed: MimeSigned? {
        guard contentType.isMultipart, contentType.subtype == "signed", parts.count >= 2 else {
            return nil
        }

        return MimeSigned(content: parts[0], signature: parts[1], protocol: contentType["protocol"], micalg: contentType["micalg"])
    }

    /// This entity and all its parts, depth first. Embedded messages are not entered.
    public var allParts: [MimeEntity] {
        var result = [self]
        for part in parts {
            result += part.allParts
        }

        return result
    }

    /// What was malformed in this entity and its parts.
    public var allIssues: [MimeIssue] {
        return allParts.flatMap { $0.issues }
    }

    /// The plain text body: the first text/plain part that is not an attachment.
    public var textBody: String? {
        return textBodyPart?.text
    }

    /// The HTML body: the first text/html part that is not an attachment.
    public var htmlBody: String? {
        return htmlBodyPart?.text
    }

    /// The part `textBody` comes from.
    public var textBodyPart: MimeEntity? {
        return bodyPart(subtype: "plain")
    }

    /// The part `htmlBody` comes from.
    public var htmlBodyPart: MimeEntity? {
        return bodyPart(subtype: "html")
    }

    private func bodyPart(subtype: String) -> MimeEntity? {
        if contentType.isMultipart {
            // A signature is not part of the body.
            let searched = contentType.subtype == "signed" ? Array(parts.prefix(1)) : parts
            for part in searched {
                if let found = part.bodyPart(subtype: subtype) {
                    return found
                }
            }

            return nil
        }

        return contentType.type == "text" && contentType.subtype == subtype && !isAttachment ? self : nil
    }

    /// The parts that are not containers, bodies or signatures: attached files, inline images, and embedded messages, which are
    /// not entered.
    public var attachments: [MimeEntity] {
        let bodies = [textBodyPart?.sourceRange, htmlBodyPart?.sourceRange]
        var result = [MimeEntity]()
        func collect(_ entity: MimeEntity) {
            if entity.contentType.isMultipart {
                let searched = entity.contentType.subtype == "signed" ? Array(entity.parts.prefix(1)) : entity.parts
                searched.forEach(collect)
            } else if !bodies.contains(entity.sourceRange) {
                result.append(entity)
            }
        }
        collect(self)

        return result
    }

    /// The part with a Content-ID, given as the ID itself, with or without angle brackets, or as an [RFC 2392] "cid:" URL, as an
    /// HTML body refers to an inline image. Embedded messages are not searched.
    public func part(contentId: String) -> MimeEntity? {
        let wanted = MimeEntity.normalizeContentId(contentId)
        let candidates = allParts.filter { $0.contentId != nil }
        return candidates.first { $0.contentId == wanted } ??
            candidates.first { $0.contentId!.caseInsensitiveEquals(wanted) }
    }

    /// [RFC 2557] The part that a URL in an HTML body refers to, such as an image's "src": for a "cid:" URL, the part with that
    /// Content-ID (see `part(contentId:)`); otherwise the part whose Content-Location is the same URL.
    ///
    /// Both URLs are resolved before comparing ([RFC 2557] 5): `url` against `baseURL`, which should be the HTML's <base> if it
    /// has one, or else the HTML part's `baseURL`; and each Content-Location against its part's Content-Base, or else that of the
    /// multipart it is in. Without a base, a relative URL resolves against "thismessage:/", so "image.png" matches a part whose
    /// Content-Location is "image.png".
    public func part(url: String, baseURL: String? = nil) -> MimeEntity? {
        let trimmed = url.trimmingCharacters(in: .whitespaces)
        if trimmed.count >= 4, trimmed.prefix(4).lowercased() == "cid:" {
            return part(contentId: trimmed)
        }

        return part(location: MimeURL.resolve(trimmed, base: baseURL), inheritedBase: nil)
    }

    private func part(location: String, inheritedBase: String?) -> MimeEntity? {
        let base = contentBase.map { MimeURL.resolve($0, base: inheritedBase) } ?? inheritedBase
        var resolvedLocation: String?
        if let contentLocation = contentLocation {
            resolvedLocation = MimeURL.resolve(contentLocation, base: base)
            if resolvedLocation == location {
                return self
            }
        }

        // [RFC 2557] 4.4 A multipart's Content-Location is the base for its parts' relative URLs when there is no Content-Base.
        let partBase = contentBase == nil ? (resolvedLocation ?? base) : base
        for part in parts {
            if let found = part.part(location: location, inheritedBase: partBase) {
                return found
            }
        }

        return nil
    }

    /// A Content-ID given as an ID or a "cid:" URL, as the ID: [RFC 2392] URLs are %-encoded.
    internal static func normalizeContentId(_ contentId: String) -> String {
        var id = contentId.trimmingCharacters(in: .whitespaces)
        if id.count >= 4, id.prefix(4).lowercased() == "cid:" {
            id = CodePages.decodeLeniently(TransferEncoding.decodePercent(Array(id.dropFirst(4).utf8)), charset: "utf-8")
        }

        return unbracket(id)
    }

    private static func unbracket(_ value: String) -> String {
        var trimmed = value.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("<") && trimmed.hasSuffix(">") && trimmed.count >= 2 {
            trimmed = String(trimmed.dropFirst().dropLast())
        }

        return trimmed
    }

    // MARK: - Reading

    /// [RFC 5322] 2.2 and 3.5: reads header fields up to the blank line. Returns the fields and where the body starts.
    private static func readHeaders(_ input: [UInt8], range: Range<Int>, isTopLevel: Bool,
                                    issues: inout [MimeIssue]) -> ([MimeHeader], Int) {
        var headers = [MimeHeader]()
        var name: String?
        var value = [UInt8]()
        var index = range.lowerBound
        let end = range.upperBound

        func finish() {
            if let name = name {
                headers.append(MimeHeader(name: name, rawValue: decodeHeaderBytes(trim(value))))
            }
            name = nil
            value.removeAll(keepingCapacity: true)
        }

        while index < end {
            let lineEnd = input.withUnsafeBufferPointer { MimeEntity.lineEnd($0, from: index, end: end) }
            let contentEnd = lineEnd.content

            // The blank line that ends the header section.
            if contentEnd == index {
                finish()
                return (headers, lineEnd.next)
            }

            let first = input[index]
            if (first == UInt8(ascii: " ") || first == UInt8(ascii: "\t")) && name != nil {
                // 2.2.3 Unfolding: a continuation line keeps its leading whitespace.
                value += input[index..<contentEnd]
                index = lineEnd.next
                continue
            }

            // An mbox "From " line before the first field.
            if isTopLevel && index == range.lowerBound && contentEnd - index >= 5 && Array(input[index..<(index + 5)]) == Array("From ".utf8) {
                index = lineEnd.next
                continue
            }

            guard let colon = input[index..<contentEnd].firstIndex(of: UInt8(ascii: ":")), colon > index,
                  !input[index..<colon].contains(where: { $0 <= 0x20 && $0 != UInt8(ascii: " ") && $0 != UInt8(ascii: "\t") }) else {
                // Not a field: the header section ends, and the body starts on this line.
                finish()
                issues.append(.malformedHeaderLine(offset: index))
                return (headers, index)
            }

            finish()
            var nameEnd = colon
            while nameEnd > index && (input[nameEnd - 1] == UInt8(ascii: " ") || input[nameEnd - 1] == UInt8(ascii: "\t")) {
                nameEnd -= 1
            }
            if nameEnd == index || input[index..<nameEnd].contains(where: { $0 == UInt8(ascii: " ") || $0 == UInt8(ascii: "\t") }) {
                finish()
                issues.append(.malformedHeaderLine(offset: index))
                return (headers, index)
            }
            name = String(decoding: input[index..<nameEnd], as: UTF8.self)
            value += input[(colon + 1)..<contentEnd]
            index = lineEnd.next
        }

        // No blank line: the input is all headers.
        finish()
        return (headers, end)
    }

    /// Calls `body` with each header field as it's written: its name, where its colon is, and its bytes without the last line ending.
    /// The bytes are only valid during the call.
    func withHeaderFields<Result>(_ body: ([(name: String, colon: Int, bytes: UnsafeBufferPointer<UInt8>)]) throws -> Result) rethrows -> Result {
        return try input.withUnsafeBufferPointer { input in
            var fields: [(name: String, colon: Int, bytes: UnsafeBufferPointer<UInt8>)] = []
            fields.reserveCapacity(headers.count)
            var start: Int?
            var fieldEnd = sourceRange.lowerBound

            func finish() {
                // `readHeaders` has read the same lines, so each field has a name and a colon.
                if let start, let colon = input[start..<fieldEnd].firstIndex(of: UInt8(ascii: ":")) {
                    let name = String(decoding: input[start..<colon], as: UTF8.self).trimmingCharacters(in: .whitespaces)
                    fields.append((name, colon - start, UnsafeBufferPointer(rebasing: input[start..<fieldEnd])))
                }
            }

            var index = sourceRange.lowerBound
            while index < bodyRange.lowerBound {
                let line = MimeEntity.lineEnd(input, from: index, end: bodyRange.lowerBound)
                if line.content == index {
                    break
                }
                let isContinuation = start != nil && (input[index] == UInt8(ascii: " ") || input[index] == UInt8(ascii: "\t"))
                if !isContinuation {
                    finish()
                    // An mbox "From " line before a message's first field isn't one.
                    let isMboxLine = index == 0 && input[index..<line.content].starts(with: "From ".utf8)
                    start = isMboxLine ? nil : index
                }
                fieldEnd = line.content
                index = line.next
            }
            finish()
            return try body(fields)
        }
    }

    /// The end of the line starting at `start`: where its content ends (before CR LF, LF or a lone CR), and where the next line
    /// starts.
    private static func lineEnd(_ input: UnsafeBufferPointer<UInt8>, from start: Int, end: Int) -> (content: Int, next: Int) {
        guard start < end, let base = input.baseAddress else {
            return (end, end)
        }

        // memchr finds the LF, then the line before it is searched for a CR: each byte is looked at at most twice.
        let origin = UnsafeRawPointer(base)
        let lineFeed = memchr(base + start, Int32(UInt8(ascii: "\n")), end - start).map { origin.distance(to: $0) } ?? end
        if let carriageReturn = memchr(base + start, Int32(UInt8(ascii: "\r")), lineFeed - start) {
            let index = origin.distance(to: carriageReturn)
            return index + 1 == lineFeed && lineFeed < end ? (index, lineFeed + 1) : (index, index + 1)
        }

        return lineFeed == end ? (end, end) : (lineFeed, lineFeed + 1)
    }

    /// [RFC 2046] 5.1.1 Splits a multipart body at its delimiter lines: "--boundary", optional whitespace, and the line end, or
    /// "--boundary--" for the close delimiter. The line break before a delimiter belongs to it, not to the part before.
    private static func split(_ input: [UInt8], body: Range<Int>, boundary delimiter: [UInt8])
        -> (parts: [Range<Int>], preamble: Range<Int>?, epilogue: Range<Int>?) {
        return input.withUnsafeBufferPointer { split($0, body: body, boundary: delimiter) }
    }

    private static func split(_ input: UnsafeBufferPointer<UInt8>, body: Range<Int>, boundary delimiter: [UInt8])
        -> (parts: [Range<Int>], preamble: Range<Int>?, epilogue: Range<Int>?) {
        var parts = [Range<Int>]()
        var preamble: Range<Int>?
        var partStart: Int?
        var lineStart = body.lowerBound
        let end = body.upperBound

        while lineStart < end {
            let line = lineEnd(input, from: lineStart, end: end)
            if let isClose = MimeEntity.delimiterLine(input, line: lineStart..<line.content, delimiter: delimiter) {
                let contentEnd = MimeEntity.beforeLineBreak(input, at: lineStart, start: partStart ?? body.lowerBound)
                if let start = partStart {
                    parts.append(start..<max(start, contentEnd))
                } else if contentEnd > body.lowerBound {
                    preamble = body.lowerBound..<contentEnd
                }

                if isClose {
                    return (parts, preamble, line.next..<end)
                }
                partStart = line.next
            }
            lineStart = line.next
        }

        if let start = partStart {
            parts.append(start..<end)
        }

        return (parts, preamble, nil)
    }

    /// Whether a line is a delimiter: nil if it is not, true if it is the close delimiter.
    private static func delimiterLine(_ input: UnsafeBufferPointer<UInt8>, line: Range<Int>, delimiter: [UInt8]) -> Bool? {
        guard line.count >= delimiter.count, input[line.lowerBound] == UInt8(ascii: "-") else {
            return nil
        }
        for offset in 0..<delimiter.count where input[line.lowerBound + offset] != delimiter[offset] {
            return nil
        }

        var index = line.lowerBound + delimiter.count
        var isClose = false
        if index + 1 < line.upperBound && input[index] == UInt8(ascii: "-") && input[index + 1] == UInt8(ascii: "-") {
            isClose = true
            index += 2
        }

        // Transport padding: only whitespace may follow.
        while index < line.upperBound {
            if input[index] != UInt8(ascii: " ") && input[index] != UInt8(ascii: "\t") {
                return nil
            }
            index += 1
        }

        return isClose
    }

    /// The position before the line break that ends just before `position`, if there is one after `start`.
    private static func beforeLineBreak(_ input: UnsafeBufferPointer<UInt8>, at position: Int, start: Int) -> Int {
        var end = position
        if end > start && input[end - 1] == UInt8(ascii: "\n") {
            end -= 1
            if end > start && input[end - 1] == UInt8(ascii: "\r") {
                end -= 1
            }
        } else if end > start && input[end - 1] == UInt8(ascii: "\r") {
            end -= 1
        }

        return end
    }

    private static func trim(_ bytes: [UInt8]) -> ArraySlice<UInt8> {
        var start = 0
        var end = bytes.count
        while start < end && HeaderParameters.isSpace(bytes[start]) {
            start += 1
        }
        while end > start && HeaderParameters.isSpace(bytes[end - 1]) {
            end -= 1
        }

        return bytes[start..<end]
    }

    /// [RFC 6532] Header bytes: UTF-8, or Windows-1252 from older writers.
    private static func decodeHeaderBytes(_ bytes: ArraySlice<UInt8>) -> String {
        return CodePages.decodeLeniently(bytes, charset: "utf-8")
    }
}

/// [RFC 1847] 2.1 multipart/signed: content, and a signature over it.
public struct MimeSigned: Sendable {
    /// The signed content, which is what a reader shows.
    public let content: MimeEntity
    /// The signature part, such as application/pkcs7-signature ([RFC 8551]) or application/pgp-signature ([RFC 3156]).
    public let signature: MimeEntity
    /// The protocol parameter: the signature's media type.
    public let `protocol`: String?
    /// The micalg parameter: the hash algorithm the signature uses, such as "sha-256" or "pgp-sha1".
    public let micalg: String?

    /// The bytes the signature covers: the content part with its MIME headers, exactly as it appears in the input ([RFC 1847]
    /// 2.1). This library does not verify signatures.
    public var signedData: Data {
        return content.source
    }
}

extension String {
    /// Compares ASCII letters without case, as header field names, parameter names and Content-IDs compare.
    func caseInsensitiveEquals(_ other: String) -> Bool {
        let left = utf8, right = other.utf8
        guard left.count == right.count else {
            return false
        }

        let lowerA = UInt8(ascii: "a"), lowerZ = UInt8(ascii: "z")
        return zip(left, right).allSatisfy { (a: UInt8, b: UInt8) -> Bool in
            if a == b {
                return true
            }

            // Setting bit 0x20 lowercases an ASCII letter; other bytes must be equal as they are.
            let lowered: UInt8 = a | 0x20
            return lowered == b | 0x20 && lowered >= lowerA && lowered <= lowerZ
        }
    }
}
