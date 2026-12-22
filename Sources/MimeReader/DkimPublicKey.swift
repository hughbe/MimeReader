//
//  DkimPublicKey.swift
//
//
//  Created by Hugh Bellamy on 22/12/2026.
//

import Foundation

/// [RFC 6376] 3.6.1 The public key that a domain's DKIM signatures are checked with, from a TXT record in DNS.
///
/// The record is at `DkimSignature.publicKeyName`. A TXT record can hold several strings, which are joined with nothing between them.
public struct DkimPublicKey: Sendable {
    public enum KeyType: String, Sendable {
        case rsa
        /// [RFC 8463]
        case ed25519
    }

    /// The record's tags and their values, without white space.
    public let tags: [String: String]

    /// k= What kind of key it is, which is RSA if the tag is missing. Nil if it's unknown.
    public var keyType: KeyType? { KeyType(rawValue: (tags["k"] ?? "rsa").lowercased()) }

    /// h= The hash algorithms that signatures made with the key can use, as written. Nil if any can be used.
    public var hashAlgorithms: [String]? { tags["h"].map { $0.split(separator: ":").map(String.init) } }

    /// s= What the key is for: "email", or "*" for everything.
    public var services: [String] { (tags["s"] ?? "*").split(separator: ":").map(String.init) }

    /// t= The flags, such as "y" for a domain that is testing DKIM.
    public var flags: [String] { (tags["t"] ?? "").split(separator: ":").map(String.init) }

    /// t=y The domain is testing DKIM.
    public var isTesting: Bool { flags.contains("y") }

    /// p= is empty: the domain has withdrawn the key.
    public var isRevoked: Bool { tags["p"]?.isEmpty ?? false }

    /// p= The key as the record has it: a SubjectPublicKeyInfo or an RSAPublicKey for RSA, and the 32 bytes of the key for Ed25519.
    public var data: Data? { tags["p"].flatMap { $0.isEmpty ? nil : Data(base64Encoded: $0) } }

    /// An RSA key as an RSAPublicKey ([RFC 8017] A.1.1), which `SecKeyCreateWithData` takes. Nil if the key isn't RSA or is damaged.
    public var rsaPublicKey: Data? {
        guard keyType == .rsa, let data else {
            return nil
        }
        let reader = BerReader([UInt8](data))
        guard let whole = reader.element(at: 0, end: reader.bytes.count, depth: 0), whole.tag == 0x30,
              let children = reader.children(of: whole, depth: 1), children.count == 2 else {
            return nil
        }
        // An RSAPublicKey is two INTEGERs.
        if children.allSatisfy({ $0.tag == 0x02 }) {
            return Data(reader.bytes[whole.whole])
        }
        // [RFC 5280] 4.1 A SubjectPublicKeyInfo is an algorithm and a BIT STRING, whose first byte is the number of unused bits.
        guard children[0].tag == 0x30, let identifier = reader.children(of: children[0], depth: 2)?.first, identifier.tag == 0x06,
              reader.objectIdentifier(identifier) == "1.2.840.113549.1.1.1",
              children[1].tag == 0x03, reader.bytes[children[1].range].first == 0 else {
            return nil
        }
        return Data(reader.bytes[children[1].range].dropFirst())
    }

    /// Reads a TXT record. Nil if it isn't a DKIM key: it has no p= tag, its v= tag isn't "DKIM1", or a tag is there twice or has no "=".
    public init?(record: String) {
        guard let tags = DkimSignature.tags(in: record), tags["p"] != nil, tags["v"] ?? "DKIM1" == "DKIM1" else {
            return nil
        }
        self.tags = tags
    }

    /// Whether the record lets the key be used for a signature: it's for email, it's the kind of key in a=, it allows the hash, and if
    /// it has the "s" flag, the domain in i= is the one in d=.
    public func allows(_ signature: DkimSignature) -> Bool {
        let algorithm = (signature.algorithm ?? "").lowercased().split(separator: "-").map(String.init)
        guard algorithm.count == 2, algorithm[0] == keyType?.rawValue,
              hashAlgorithms?.contains(where: { $0.lowercased() == algorithm[1] }) ?? true,
              services.contains(where: { $0 == "*" || $0.lowercased() == "email" }) else {
            return false
        }
        guard flags.contains("s"), let identity = signature.identity else {
            return true
        }
        return identity.split(separator: "@", omittingEmptySubsequences: false).last?.lowercased() == signature.domain?.lowercased()
    }
}
