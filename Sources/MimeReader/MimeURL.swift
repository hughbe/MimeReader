//
//  MimeURL.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import CodePages
import Foundation

/// [RFC 2557] URLs as an HTML body and the Content-Location of the parts it refers to use them.
public enum MimeURL {
    /// [RFC 2557] 5 The base that relative URLs are resolved against when nothing gives one.
    public static let defaultBase = "thismessage:/"

    /// The absolute URL that `reference` refers to, resolved against `base` ([RFC 3986] 5.2), or against
    /// "thismessage:/" if `base` is nil or not absolute itself ([RFC 2557] 5). The result is normalized for comparing: the scheme and
    /// host are lowercase, %-escapes are decoded, dot segments are removed and any fragment is dropped. Leading and trailing
    /// whitespace, and angle brackets around the whole URL, are ignored.
    public static func resolve(_ reference: String, base: String? = nil) -> String {
        let defaultBaseParts = URLParts(MimeURL.defaultBase)
        var baseParts = base.map { URLParts(clean($0)) } ?? defaultBaseParts
        if baseParts.scheme == nil {
            baseParts = defaultBaseParts.resolving(baseParts)
        }

        return baseParts.resolving(URLParts(clean(reference))).normalized
    }

    /// The URL without surrounding whitespace or angle brackets ([RFC 2557] allows a Content-Location to be folded and quoted).
    private static func clean(_ url: String) -> String {
        var url = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if url.hasPrefix("<") && url.hasSuffix(">") && url.count >= 2 {
            url = String(url.dropFirst().dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if url.hasPrefix("\"") && url.hasSuffix("\"") && url.count >= 2 {
            url = String(url.dropFirst().dropLast())
        }

        // Folding whitespace inside the URL is not part of it.
        return url.replacingOccurrences(of: "\r\n", with: "").replacingOccurrences(of: "\n", with: "")
    }
}

/// [RFC 3986] Appendix B The components of a URI reference.
private struct URLParts {
    var scheme: String?
    var authority: String?
    var path: String
    var query: String?

    init(scheme: String?, authority: String?, path: String, query: String?) {
        self.scheme = scheme
        self.authority = authority
        self.path = path
        self.query = query
    }

    init(_ string: String) {
        var rest = Substring(string)
        if let hash = rest.firstIndex(of: "#") {
            rest = rest[..<hash]
        }

        // A scheme is ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) before the first ":", which comes before any "/", "?" or "#".
        if let colon = rest.firstIndex(of: ":") {
            let candidate = rest[..<colon]
            if let first = candidate.first, first.isASCII && first.isLetter,
               candidate.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "-" || $0 == ".") }) {
                scheme = candidate.lowercased()
                rest = rest[rest.index(after: colon)...]
            }
        }

        if rest.hasPrefix("//") {
            rest = rest.dropFirst(2)
            let end = rest.firstIndex { $0 == "/" || $0 == "?" } ?? rest.endIndex
            authority = rest[..<end].lowercased()
            rest = rest[end...]
        }

        if let question = rest.firstIndex(of: "?") {
            query = String(rest[rest.index(after: question)...])
            rest = rest[..<question]
        }

        path = String(rest)
    }

    /// [RFC 3986] 5.2.2 The target of `reference` with this as the base.
    func resolving(_ reference: URLParts) -> URLParts {
        if reference.scheme != nil {
            return URLParts(scheme: reference.scheme, authority: reference.authority,
                            path: URLParts.removeDotSegments(reference.path), query: reference.query)
        }
        if reference.authority != nil {
            return URLParts(scheme: scheme, authority: reference.authority,
                            path: URLParts.removeDotSegments(reference.path), query: reference.query)
        }
        if reference.path.isEmpty {
            return URLParts(scheme: scheme, authority: authority, path: path, query: reference.query ?? query)
        }
        if reference.path.hasPrefix("/") {
            return URLParts(scheme: scheme, authority: authority, path: URLParts.removeDotSegments(reference.path),
                            query: reference.query)
        }

        // 5.2.3 Merge paths.
        let merged: String
        if authority != nil && path.isEmpty {
            merged = "/" + reference.path
        } else if let slash = path.lastIndex(of: "/") {
            merged = path[...slash] + reference.path
        } else {
            merged = reference.path
        }

        return URLParts(scheme: scheme, authority: authority, path: URLParts.removeDotSegments(merged), query: reference.query)
    }

    /// [RFC 3986] 5.2.4 Remove Dot Segments.
    static func removeDotSegments(_ path: String) -> String {
        guard path.contains(".") else {
            return path
        }

        var output = [Substring]()
        let segments = path.split(separator: "/", omittingEmptySubsequences: false)
        for (index, segment) in segments.enumerated() {
            let isLast = index == segments.count - 1
            switch segment {
            case ".":
                if isLast {
                    output.append("")
                }
            case "..":
                // Never remove the empty segment before a leading "/".
                if output.count > 1 || (output.count == 1 && !output[0].isEmpty) {
                    output.removeLast()
                }
                if isLast {
                    output.append("")
                }
            default:
                output.append(segment)
            }
        }

        var result = output.joined(separator: "/")
        if path.hasPrefix("/") && !result.hasPrefix("/") {
            result = "/" + result
        }

        return result
    }

    /// The URL for comparing, with %-escapes decoded.
    var normalized: String {
        var result = ""
        if let scheme = scheme {
            result += scheme + ":"
        }
        if let authority = authority {
            result += "//" + authority
        }
        result += URLParts.decodePercent(path)
        if let query = query {
            result += "?" + URLParts.decodePercent(query)
        }

        return result
    }

    private static func decodePercent(_ text: String) -> String {
        guard text.contains("%") else {
            return text
        }

        return CodePages.decodeLeniently(TransferEncoding.decodePercent(Array(text.utf8)), charset: "utf-8")
    }
}
