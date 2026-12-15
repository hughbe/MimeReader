//
//  MimeContentType.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

/// [RFC 2045] 5 The Content-Type header: a media type and its parameters.
import CodePages

public struct MimeContentType: Sendable, Equatable {
    /// The top-level type, lowercased, such as "text" or "multipart".
    public let type: String
    /// The subtype, lowercased, such as "plain" or "mixed".
    public let subtype: String
    /// The parameters by lowercased name. Values are decoded: [RFC 2231] continuations, charsets and escapes, and [RFC 2047]
    /// encoded words, which some writers use in parameters.
    public let parameters: [String: String]

    /// "type/subtype".
    public var mimeType: String {
        return type + "/" + subtype
    }

    /// A parameter, by name in any case.
    public subscript(_ parameter: String) -> String? {
        return parameters[parameter.lowercased()]
    }

    /// The charset parameter of a text type.
    public var charset: String? {
        return parameters["charset"]
    }

    /// The boundary parameter of a multipart type.
    public var boundary: String? {
        return parameters["boundary"]
    }

    public var isMultipart: Bool {
        return type == "multipart"
    }

    public init(type: String, subtype: String, parameters: [String: String] = [:]) {
        self.type = type.lowercased()
        self.subtype = subtype.lowercased()
        self.parameters = parameters
    }

    /// [RFC 2045] 5.2 The type of an entity with no Content-Type header, or one that cannot be read.
    public static let defaultType = MimeContentType(type: "text", subtype: "plain", parameters: ["charset": "us-ascii"])

    /// [RFC 2046] 5.1.5 The default type of a part of multipart/digest.
    public static let digestPartDefaultType = MimeContentType(type: "message", subtype: "rfc822")

    /// Parses a Content-Type header value. Nil if it has no "type/subtype".
    public init?(headerValue: String) {
        let (value, parameters) = HeaderParameters.parse(headerValue)
        let parts = value.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
            return nil
        }

        self.init(type: String(parts[0]), subtype: String(parts[1]), parameters: parameters)
    }
}

/// [RFC 2183] The Content-Disposition header: whether a part is shown inline or is an attachment, and its filename.
public struct MimeContentDisposition: Sendable, Equatable {
    /// The disposition type, lowercased: "inline", "attachment", or another type.
    public let type: String
    /// The parameters by lowercased name, decoded as `MimeContentType.parameters` is.
    public let parameters: [String: String]

    public var isAttachment: Bool {
        return type == "attachment"
    }

    public var isInline: Bool {
        return type == "inline"
    }

    /// The filename parameter.
    public var filename: String? {
        return parameters["filename"]
    }

    public subscript(_ parameter: String) -> String? {
        return parameters[parameter.lowercased()]
    }

    public init(type: String, parameters: [String: String] = [:]) {
        self.type = type.lowercased()
        self.parameters = parameters
    }

    /// Parses a Content-Disposition header value. Nil if it has no disposition type.
    public init?(headerValue: String) {
        let (value, parameters) = HeaderParameters.parse(headerValue)
        guard !value.isEmpty else {
            return nil
        }

        self.init(type: value, parameters: parameters)
    }
}

/// Parses "value; name=value; ..." as [RFC 2045] 5.1 and [RFC 2231] define it, leniently.
internal enum HeaderParameters {
    static func parse(_ headerValue: String) -> (value: String, parameters: [String: String]) {
        let bytes = Array(headerValue.utf8)
        var index = 0

        // The main value, without whitespace or comments: "text / plain (comment)" is "text/plain".
        var value = [UInt8]()
        while index < bytes.count && bytes[index] != UInt8(ascii: ";") {
            if bytes[index] == UInt8(ascii: "(") {
                index = skipComment(bytes, at: index)
                continue
            }
            if !isSpace(bytes[index]) {
                value.append(bytes[index])
            }
            index += 1
        }

        var plain = [String: String]()
        var sections = [String: [(number: Int, extended: Bool, value: String)]]()
        while index < bytes.count {
            // Skip the ";" and any empty parameters.
            index += 1
            index = skipCFWS(bytes, at: index)
            let nameStart = index
            while index < bytes.count && bytes[index] != UInt8(ascii: "=") && bytes[index] != UInt8(ascii: ";") &&
                !isSpace(bytes[index]) && bytes[index] != UInt8(ascii: "(") {
                index += 1
            }
            let name = String(decoding: bytes[nameStart..<index], as: UTF8.self).lowercased()
            index = skipCFWS(bytes, at: index)
            guard index < bytes.count, bytes[index] == UInt8(ascii: "=") else {
                // A parameter with no value: skip to the next.
                while index < bytes.count && bytes[index] != UInt8(ascii: ";") {
                    index += 1
                }
                continue
            }

            index = skipCFWS(bytes, at: index + 1)
            var rawValue = [UInt8]()
            if index < bytes.count && bytes[index] == UInt8(ascii: "\"") {
                index += 1
                while index < bytes.count && bytes[index] != UInt8(ascii: "\"") {
                    if bytes[index] == UInt8(ascii: "\\") && index + 1 < bytes.count {
                        index += 1
                    }
                    rawValue.append(bytes[index])
                    index += 1
                }
                // The closing quote, then anything up to the next ";".
                while index < bytes.count && bytes[index] != UInt8(ascii: ";") {
                    index += 1
                }
            } else {
                // A token, or, leniently, anything up to the next ";": writers leave spaces in unquoted filenames.
                while index < bytes.count && bytes[index] != UInt8(ascii: ";") {
                    rawValue.append(bytes[index])
                    index += 1
                }
                while let last = rawValue.last, isSpace(last) {
                    rawValue.removeLast()
                }
            }

            guard !name.isEmpty else {
                continue
            }

            let string = String(decoding: rawValue, as: UTF8.self)
            if let star = name.firstIndex(of: "*") {
                // [RFC 2231] name*, name*N or name*N*.
                let base = String(name[..<star])
                var rest = name[name.index(after: star)...]
                let extended: Bool
                let number: Int
                if rest.isEmpty {
                    extended = true
                    number = 0
                } else {
                    extended = rest.hasSuffix("*")
                    if extended {
                        rest = rest.dropLast()
                    }
                    guard let parsed = Int(rest), parsed >= 0, parsed < 10_000 else {
                        continue
                    }
                    number = parsed
                }
                sections[base, default: []].append((number, extended, string))
            } else if plain[name] == nil {
                plain[name] = string.contains("=?") ? EncodedWords.decode(string) : string
            }
        }

        // RFC 2231 values take the place of plain ones with the same name.
        for (name, parts) in sections {
            plain[name] = assemble(parts.sorted { $0.number < $1.number })
        }

        return (String(decoding: value, as: UTF8.self).lowercased(), plain)
    }

    /// [RFC 2231] 3 and 4: joins a parameter's sections, decoding the extended ones in the charset the first one names.
    private static func assemble(_ sections: [(number: Int, extended: Bool, value: String)]) -> String {
        var charset: String?
        var bytes = [UInt8]()
        for (position, section) in sections.enumerated() {
            var value = Array(section.value.utf8)
            if section.extended {
                if position == 0 {
                    // charset'language'value
                    if let first = value.firstIndex(of: UInt8(ascii: "'")),
                       let second = value[(first + 1)...].firstIndex(of: UInt8(ascii: "'")) {
                        let name = String(decoding: value[..<first], as: UTF8.self)
                        charset = name.isEmpty ? nil : name
                        value = Array(value[(second + 1)...])
                    }
                }
                bytes += TransferEncoding.decodePercent(value)
            } else {
                bytes += value
            }
        }

        return CodePages.decodeLeniently(bytes, charset: charset ?? "utf-8")
    }

    static func skipCFWS(_ bytes: [UInt8], at start: Int) -> Int {
        var index = start
        while index < bytes.count {
            if isSpace(bytes[index]) {
                index += 1
            } else if bytes[index] == UInt8(ascii: "(") {
                index = skipComment(bytes, at: index)
            } else {
                break
            }
        }

        return index
    }

    /// [RFC 5322] 3.2.2 A comment, which can nest and contain escaped characters. Returns the index after it.
    static func skipComment(_ bytes: [UInt8], at start: Int) -> Int {
        var depth = 0
        var index = start
        while index < bytes.count {
            switch bytes[index] {
            case UInt8(ascii: "\\"):
                index += 1
            case UInt8(ascii: "("):
                depth += 1
            case UInt8(ascii: ")"):
                depth -= 1
                if depth == 0 {
                    return index + 1
                }
            default:
                break
            }
            index += 1
        }

        return bytes.count
    }

    static func isSpace(_ byte: UInt8) -> Bool {
        return byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\t") || byte == UInt8(ascii: "\r") || byte == UInt8(ascii: "\n")
    }
}
