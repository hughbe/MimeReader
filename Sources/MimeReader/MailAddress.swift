//
//  MailAddress.swift
//
//
//  Created by Hugh Bellamy on 15/12/2026.
//

import Foundation

/// [RFC 5322] 3.4 A mailbox: an email address with the name shown for it, as in "Jane Doe <jane@example.com>".
///
/// Header fields such as From, To and Cc hold lists of these. `MailAddress.parseList(_:)` reads one, including the forms real mail
/// uses beyond the strict grammar: encoded words in names ([RFC 2047]), names quoted around commas, the old "address (Name)" form,
/// groups, and obsolete source routes.
public struct MailAddress: Sendable, Hashable, CustomStringConvertible {
    /// The display name, with quoting removed and encoded words decoded. Nil if there is none.
    public let name: String?
    /// The address (addr-spec), such as "jane@example.com", without angle brackets. Nil if the mailbox has none, as with a name
    /// alone or an empty "<>".
    public let address: String?
    /// The name of the group ([RFC 5322] 3.4 group) the mailbox was listed in, as in "Team: a@example.com, b@example.com;".
    public let group: String?

    public init(name: String?, address: String?, group: String? = nil) {
        self.name = name
        self.address = address
        self.group = group
    }

    /// "Name <address>", or whichever of the two there is.
    public var description: String {
        switch (name, address) {
        case let (name?, address?) where name != address:
            return "\(name) <\(address)>"
        case let (name?, _):
            return name
        case let (nil, address?):
            return address
        case (nil, nil):
            return ""
        }
    }

    /// The mailboxes in an address list ([RFC 5322] 3.4 address-list): a header field's value as written, with encoded words still
    /// encoded (`MimeHeader.rawValue`). Decoding encoded words first could turn an encoded comma into a separator.
    ///
    /// Commas and semicolons inside quoted strings, comments and angle brackets don't separate mailboxes. An empty group, such as
    /// "undisclosed-recipients:;", gives no mailboxes.
    public static func parseList(_ rawValue: String) -> [MailAddress] {
        var mailboxes: [MailAddress] = []
        var current = ""
        var group: String?
        var inQuotes = false
        var angleDepth = 0
        var commentDepth = 0
        var inDomainLiteral = false
        var escaped = false

        func finishMailbox() {
            if let mailbox = parseMailbox(current, group: group) {
                mailboxes.append(mailbox)
            }
            current = ""
        }

        for character in rawValue {
            if escaped {
                current.append(character)
                escaped = false
                continue
            }

            let atTopLevel = !inQuotes && commentDepth == 0 && angleDepth == 0 && !inDomainLiteral
            switch character {
            // A domain literal, such as "[IPv6:2001:db8::1]", holds colons that don't start a group.
            case "[" where !inQuotes && commentDepth == 0:
                inDomainLiteral = true
                current.append(character)
            case "]" where inDomainLiteral:
                inDomainLiteral = false
                current.append(character)
            case "\\" where inQuotes || commentDepth > 0:
                current.append(character)
                escaped = true
            case "\"" where commentDepth == 0:
                inQuotes.toggle()
                current.append(character)
            case "(" where !inQuotes:
                commentDepth += 1
                current.append(character)
            case ")" where !inQuotes && commentDepth > 0:
                commentDepth -= 1
                current.append(character)
            case "<" where !inQuotes && commentDepth == 0:
                angleDepth += 1
                current.append(character)
            case ">" where !inQuotes && commentDepth == 0 && angleDepth > 0:
                angleDepth -= 1
                current.append(character)
            case "," where atTopLevel:
                finishMailbox()
            case ":" where atTopLevel && group == nil:
                // "display-name ':'" starts a group. A colon inside a mailbox at the top level can only be that.
                group = displayName(current) ?? ""
                current = ""
            case ";" where atTopLevel:
                finishMailbox()
                group = nil
            default:
                current.append(character)
            }
        }
        finishMailbox()
        return mailboxes
    }

    /// One mailbox: "name <address>", "address (name)", or "address".
    private static func parseMailbox(_ text: String, group: String?) -> MailAddress? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return nil
        }

        let groupName = group.flatMap { $0.isEmpty ? nil : $0 }
        if let open = angleBracketStart(in: trimmed), let close = trimmed[open...].firstIndex(of: ">") {
            var address = String(trimmed[trimmed.index(after: open)..<close])
            // [RFC 5322] 4.4 obs-route: "<@relay1,@relay2:user@example.com>".
            if address.hasPrefix("@"), let colon = address.firstIndex(of: ":") {
                address = String(address[address.index(after: colon)...])
            }
            address = removingComments(address).trimmingCharacters(in: .whitespaces)
            let name = displayName(String(trimmed[..<open]))
            guard name != nil || !address.isEmpty else {
                return nil
            }
            return MailAddress(name: name, address: address.isEmpty ? nil : address, group: groupName)
        }

        // The old form puts the name in a comment after the address.
        let address = removingComments(trimmed).trimmingCharacters(in: .whitespaces)

        // A name with no address, as some writers put a recipient they had no address for: quoted ("To: "Sven S."") or more
        // than one word. A single word without "@" is kept as an address, as a local mailbox such as "root" is.
        if !address.contains("@"), address.hasPrefix("\"") || address.contains(where: \.isWhitespace) {
            return displayName(trimmed).map { MailAddress(name: $0, address: nil, group: groupName) }
        }
        let comment = lastComment(in: trimmed).flatMap(commentName)
        guard comment != nil || !address.isEmpty else {
            return nil
        }
        return MailAddress(name: comment, address: address.isEmpty ? nil : address, group: groupName)
    }

    /// Where the angle-bracketed address starts: the last "<" that isn't in a quoted string or comment.
    private static func angleBracketStart(in text: String) -> String.Index? {
        var inQuotes = false
        var commentDepth = 0
        var escaped = false
        var result: String.Index?
        for index in text.indices {
            let character = text[index]
            if escaped {
                escaped = false
                continue
            }
            switch character {
            case "\\" where inQuotes || commentDepth > 0: escaped = true
            case "\"" where commentDepth == 0: inQuotes.toggle()
            case "(" where !inQuotes: commentDepth += 1
            case ")" where !inQuotes && commentDepth > 0: commentDepth -= 1
            case "<" where !inQuotes && commentDepth == 0: result = index
            default: break
            }
        }
        return result
    }

    /// The display name: quoted strings unquoted, comments removed, whitespace collapsed, encoded words decoded.
    private static func displayName(_ text: String) -> String? {
        return collapsed(unquoted(removingComments(text)))
    }

    /// A comment used as the name, as in "address (Name)": nested comments are part of it, and quoted pairs are unescaped.
    private static func commentName(_ text: String) -> String? {
        var result = ""
        var escaped = false
        for character in text {
            if escaped {
                result.append(character)
                escaped = false
            } else if character == "\\" {
                escaped = true
            } else {
                result.append(character)
            }
        }
        return collapsed(result)
    }

    /// Whitespace runs, including folded line breaks, as single spaces; encoded words decoded. Nil if nothing is left.
    private static func collapsed(_ text: String) -> String? {
        // "\r\n" is one Character in Swift, so whitespace is split on by kind, not by listing characters.
        let words = text.split(whereSeparator: \.isWhitespace)
        let name = EncodedWords.decode(words.joined(separator: " ")).trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }

    /// Text with the quotes of its quoted strings removed and their quoted pairs ("\"" and "\\") unescaped.
    private static func unquoted(_ text: String) -> String {
        var result = ""
        var inQuotes = false
        var escaped = false
        for character in text {
            if escaped {
                result.append(character)
                escaped = false
            } else if character == "\\" && inQuotes {
                escaped = true
            } else if character == "\"" {
                inQuotes.toggle()
            } else {
                result.append(character)
            }
        }
        return result
    }

    /// Text without its comments ([RFC 5322] 3.2.2), which may nest. Parentheses in quoted strings aren't comments.
    private static func removingComments(_ text: String) -> String {
        var result = ""
        var depth = 0
        var inQuotes = false
        var escaped = false
        for character in text {
            if escaped {
                if depth == 0 {
                    result.append(character)
                }
                escaped = false
                continue
            }
            switch character {
            case "\\" where inQuotes || depth > 0:
                escaped = true
                if depth == 0 {
                    result.append(character)
                }
            case "\"" where depth == 0:
                inQuotes.toggle()
                result.append(character)
            case "(" where !inQuotes:
                depth += 1
            case ")" where !inQuotes && depth > 0:
                depth -= 1
            default:
                if depth == 0 {
                    result.append(character)
                }
            }
        }
        return result
    }

    /// The text of the last top-level comment, without its parentheses.
    private static func lastComment(in text: String) -> String? {
        var depth = 0
        var inQuotes = false
        var current = ""
        var last: String?
        for character in text {
            switch character {
            case "\"" where depth == 0:
                inQuotes.toggle()
            case "(" where !inQuotes:
                if depth > 0 {
                    current.append(character)
                }
                depth += 1
            case ")" where !inQuotes && depth > 0:
                depth -= 1
                if depth == 0 {
                    last = current
                    current = ""
                } else {
                    current.append(character)
                }
            default:
                if depth > 0 {
                    current.append(character)
                }
            }
        }
        return last
    }
}

public extension MimeEntity {
    /// The mailboxes in every header field with this name, in order, such as "To" or "Resent-To".
    func addresses(_ name: String) -> [MailAddress] {
        return headers(named: name).flatMap { MailAddress.parseList($0.rawValue) }
    }

    /// [RFC 5322] 3.6.2 From: the authors. Usually one; the field allows several.
    var from: [MailAddress] {
        return addresses("From")
    }

    /// [RFC 5322] 3.6.2 Sender: who sent the message, when that isn't its author.
    var sender: MailAddress? {
        return addresses("Sender").first
    }

    /// [RFC 5322] 3.6.2 Reply-To.
    var replyTo: [MailAddress] {
        return addresses("Reply-To")
    }

    /// [RFC 5322] 3.6.3 To.
    var to: [MailAddress] {
        return addresses("To")
    }

    /// [RFC 5322] 3.6.3 Cc.
    var cc: [MailAddress] {
        return addresses("Cc")
    }

    /// [RFC 5322] 3.6.3 Bcc, which a sent message may keep.
    var bcc: [MailAddress] {
        return addresses("Bcc")
    }
}
