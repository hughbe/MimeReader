//
//  MimeHeader.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

/// [RFC 5322] 2.2 A header field.
public struct MimeHeader: Sendable, Equatable {
    /// The field name as written, such as "Content-Type".
    public let name: String
    /// The field body, unfolded (2.2.3) and trimmed, with encoded words still encoded. 8-bit bytes ([RFC 6532]) are read as
    /// UTF-8, or as Windows-1252 if they are not valid UTF-8.
    public let rawValue: String

    /// The field body with [RFC 2047] encoded words decoded.
    public var value: String {
        return EncodedWords.decode(rawValue)
    }

    public init(name: String, rawValue: String) {
        self.name = name
        self.rawValue = rawValue
    }
}

/// Something malformed that the reader worked around. A forensic reader can use these to see how a message departs from the
/// standards; others can ignore them.
public enum MimeIssue: Sendable, Equatable {
    /// [RFC 5322] 2.2 A line in the header section that is neither a field nor a continuation. The header section ends there and
    /// the body starts with that line. `offset` is the line's position in the input.
    case malformedHeaderLine(offset: Int)
    /// The Content-Type header could not be read, so the entity is text/plain ([RFC 2045] 5.2).
    case invalidContentType(String)
    /// [RFC 2046] 5.1.1 A multipart entity with no boundary parameter, read as a single part.
    case missingBoundary
    /// A multipart body with no delimiter line for its boundary, so it has no parts.
    case noParts(boundary: String)
    /// A multipart body with no close delimiter: its last part runs to the end of the body.
    case missingCloseDelimiter(boundary: String)
    /// Multipart entities nested deeper than the reader follows. The innermost is read as a single part.
    case nestingTooDeep
}
