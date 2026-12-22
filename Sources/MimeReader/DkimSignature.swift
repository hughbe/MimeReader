//
//  DkimSignature.swift
//
//
//  Created by Hugh Bellamy on 22/12/2026.
//

import Foundation

/// [RFC 6376] 3.5 A DKIM-Signature field: a domain's signature on some of a message's header fields and on a hash of its body.
///
/// The body hash can be checked without a network connection. Hash `signedBody(of:)` with `hashAlgorithm` and compare the result with
/// `bodyHash`. If they differ, the body isn't the one the domain signed. If they match, the body is the one the field describes, but
/// anyone can write a field with a matching hash: only the signature shows that the domain wrote it, and checking that needs the
/// domain's public key from DNS.
public struct DkimSignature: Sendable {
    public enum HashAlgorithm: String, Sendable {
        case sha1, sha256
    }

    /// [RFC 6376] 3.4 How the text is made the same before it's hashed, so that small changes on the way don't matter.
    public enum Canonicalization: String, Sendable {
        /// Only empty lines at the end of the body are ignored.
        case simple
        /// Spaces at the ends of lines are ignored too, and each run of spaces and tabs counts as one space.
        case relaxed
    }

    /// The field's tags and their values, without white space.
    public let tags: [String: String]

    /// d= The domain that signed the message.
    public var domain: String? { tags["d"] }
    /// s= Which of the domain's keys it was signed with. The public key is in DNS at `<selector>._domainkey.<domain>`.
    public var selector: String? { tags["s"] }
    /// i= The user or agent the message was signed for.
    public var identity: String? { tags["i"] }
    /// a= The signature and hash algorithms, such as "rsa-sha256".
    public var algorithm: String? { tags["a"] }
    /// The hash in `algorithm`, or nil if it's missing or unknown.
    public var hashAlgorithm: HashAlgorithm? {
        return algorithm?.lowercased().split(separator: "-").last.flatMap { HashAlgorithm(rawValue: String($0)) }
    }

    /// h= The header fields that are signed.
    public var signedFields: [String] { (tags["h"] ?? "").split(separator: ":").map(String.init) }
    /// b= The signature.
    public var signature: Data? { tags["b"].flatMap { Data(base64Encoded: $0) } }
    /// bh= The hash of the body.
    public var bodyHash: Data? { tags["bh"].flatMap { Data(base64Encoded: $0) } }
    /// l= How many bytes of the body are signed, if not all of it. Text can be added after them without changing the hash.
    public var bodyLength: Int? { tags["l"].flatMap(Int.init) }
    /// t= When the message was signed.
    public var date: Date? { tags["t"].flatMap(TimeInterval.init).map(Date.init(timeIntervalSince1970:)) }
    /// x= When the signature expires.
    public var expirationDate: Date? { tags["x"].flatMap(TimeInterval.init).map(Date.init(timeIntervalSince1970:)) }

    /// c= How the header is canonicalized, or nil if the tag has an unknown value.
    public var headerCanonicalization: Canonicalization? { canonicalization(at: 0) }
    /// c= How the body is canonicalized, or nil if the tag has an unknown value.
    public var bodyCanonicalization: Canonicalization? { canonicalization(at: 1) }

    private func canonicalization(at index: Int) -> Canonicalization? {
        // Each half is "simple" if it's missing, so "relaxed" alone is only for the header.
        let names = (tags["c"] ?? "").lowercased().split(separator: "/", omittingEmptySubsequences: false)
        guard index < names.count, !names[index].isEmpty else {
            return .simple
        }
        return Canonicalization(rawValue: String(names[index]))
    }

    /// Reads a field's value. Nil if a tag is there twice or has no "=", which make the field invalid ([RFC 6376] 3.2).
    public init?(_ value: String) {
        var tags: [String: String] = [:]
        for part in value.unicodeScalars.split(separator: ";", omittingEmptySubsequences: true) {
            let text = part.filter { !$0.properties.isWhitespace }
            if text.isEmpty {
                continue
            }
            guard let equals = text.firstIndex(of: "=") else {
                return nil
            }
            let name = String(String.UnicodeScalarView(text[..<equals]))
            guard !name.isEmpty, tags.updateValue(String(String.UnicodeScalarView(text[text.index(after: equals)...])), forKey: name) == nil else {
                return nil
            }
        }
        self.tags = tags
    }

    /// A message's whole body in the canonical form that the field names. Nil if the form is unknown.
    ///
    /// Mail is sent with CRLF line endings. A message that was saved with LF alone is treated as if it had them.
    public func canonicalBody(of message: MimeEntity) -> Data? {
        return bodyCanonicalization.map { form in Data(message.withBodyBytes { DkimSignature.canonicalize($0, form) }) }
    }

    /// The bytes of a message's body that `bodyHash` is the hash of: the canonical body, or its first `bodyLength` bytes. Nil if the
    /// canonical form is unknown, or if more bytes were signed than the body has.
    public func signedBody(of message: MimeEntity) -> Data? {
        guard let body = canonicalBody(of: message) else {
            return nil
        }
        guard tags["l"] != nil else {
            return body
        }
        guard let bodyLength, (0...body.count).contains(bodyLength) else {
            return nil
        }
        return body.prefix(bodyLength)
    }

    /// [RFC 6376] 3.4.3 and 3.4.4.
    static func canonicalize(_ body: UnsafeBufferPointer<UInt8>, _ canonicalization: Canonicalization) -> [UInt8] {
        let (cr, lf, space, tab) = (UInt8(0x0D), UInt8(0x0A), UInt8(0x20), UInt8(0x09))
        var output: [UInt8] = []
        output.reserveCapacity(body.count + 2)
        /// Where the last line with something in it ends, after its line ending.
        var end = 0
        var position = 0
        while position < body.count {
            var lineEnd = position
            while lineEnd < body.count, body[lineEnd] != lf {
                lineEnd += 1
            }
            var textEnd = lineEnd
            if lineEnd < body.count, textEnd > position, body[textEnd - 1] == cr {
                textEnd -= 1
            }

            let lineStart = output.count
            switch canonicalization {
            case .simple:
                output.append(contentsOf: body[position..<textEnd])
            case .relaxed:
                var hasSpace = false
                for index in position..<textEnd {
                    let byte = body[index]
                    if byte == space || byte == tab {
                        hasSpace = true
                    } else {
                        if hasSpace {
                            output.append(space)
                            hasSpace = false
                        }
                        output.append(byte)
                    }
                }
            }
            let isEmpty = output.count == lineStart
            output.append(cr)
            output.append(lf)
            if !isEmpty {
                end = output.count
            }
            position = lineEnd + 1
        }
        output.removeSubrange(end...)
        // An empty body is one line ending in the simple form, and nothing in the relaxed form.
        return output.isEmpty && canonicalization == .simple ? [cr, lf] : output
    }
}

extension MimeEntity {
    /// The DKIM signatures on a message, in the order of their fields. Fields that aren't valid are left out.
    public var dkimSignatures: [DkimSignature] {
        return headers(named: "DKIM-Signature").compactMap { DkimSignature($0.rawValue) }
    }
}
