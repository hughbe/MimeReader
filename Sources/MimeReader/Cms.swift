//
//  Cms.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation

/// [RFC 5652] 3 ContentInfo: the outer structure of CMS data, such as an S/MIME application/pkcs7-mime body or a .p7m file.
///
/// Read with BER ([X.690]), as S/MIME writers use indefinite lengths and constructed strings. Damaged or truncated data gives nil
/// rather than a crash.
public struct CmsContentInfo: Sendable {
    /// contentType: the OBJECT IDENTIFIER, in dotted form such as "1.2.840.113549.1.7.2".
    public let contentType: String

    /// The CMS data, as given.
    public let data: Data

    /// The range of the [0] EXPLICIT content in `data`, if it is there.
    let contentRange: Range<Int>?

    /// Reads the ContentInfo at the start of `data`. Bytes after it are ignored. Returns nil if `data` does not start with one.
    public init?(data: Data) {
        let reader = BerReader([UInt8](data))
        guard let info = reader.element(at: 0, end: reader.bytes.count, depth: 0), info.tag == 0x30,
              let children = reader.children(of: info, depth: 1), let typeElement = children.first, typeElement.tag == 0x06,
              let contentType = reader.objectIdentifier(typeElement) else {
            return nil
        }

        self.contentType = contentType
        self.data = data
        if children.count > 1, children[1].tag == 0xA0 {
            self.contentRange = children[1].range
        } else {
            self.contentRange = nil
        }
    }

    /// The kind of content, from `contentType`.
    public var kind: Kind {
        return Kind(objectIdentifier: contentType)
    }

    /// [RFC 5652] 5 The SignedData, if this is one that can be read.
    public var signedData: CmsSignedData? {
        guard kind == .signedData, let range = contentRange else {
            return nil
        }

        return CmsSignedData(bytes: [UInt8](data), explicitContent: range)
    }

    /// [RFC 5652] 3 Content types.
    public enum Kind: Equatable, Sendable {
        /// 1.2.840.113549.1.7.1 ([RFC 5652] 4)
        case data
        /// 1.2.840.113549.1.7.2 ([RFC 5652] 5)
        case signedData
        /// 1.2.840.113549.1.7.3 ([RFC 5652] 6)
        case envelopedData
        /// 1.2.840.113549.1.9.16.1.23 ([RFC 5083])
        case authEnvelopedData
        /// 1.2.840.113549.1.9.16.1.9 ([RFC 3274])
        case compressedData
        /// Any other content type.
        case other

        public init(objectIdentifier: String) {
            switch objectIdentifier {
            case "1.2.840.113549.1.7.1":
                self = .data
            case "1.2.840.113549.1.7.2":
                self = .signedData
            case "1.2.840.113549.1.7.3":
                self = .envelopedData
            case "1.2.840.113549.1.9.16.1.23":
                self = .authEnvelopedData
            case "1.2.840.113549.1.9.16.1.9":
                self = .compressedData
            default:
                self = .other
            }
        }
    }
}

/// [RFC 5652] 5.1 SignedData. MimeReader reads its structure; it does not verify signatures or certificates.
public struct CmsSignedData: Sendable {
    /// version.
    public let version: Int

    /// digestAlgorithms: the OBJECT IDENTIFIERs of the digest algorithms, such as "2.16.840.1.101.3.4.2.1" for SHA-256.
    public let digestAlgorithms: [String]

    /// [RFC 5652] 5.2 eContentType: the type of the signed content, usually "1.2.840.113549.1.7.1" (data).
    public let contentType: String

    /// [RFC 5652] 5.2 eContent: the signed content, or nil if it is detached (not in the SignedData). For S/MIME, a MIME entity.
    public let content: Data?

    /// certificates: each certificate, as the DER it is stored as. Includes attribute and other certificates.
    public let certificates: [Data]

    /// signerInfos.
    public let signers: [CmsSignerInfo]

    fileprivate init?(bytes: [UInt8], explicitContent: Range<Int>) {
        let reader = BerReader(bytes)
        // [0] EXPLICIT SignedData: the SEQUENCE inside it.
        guard let signedData = reader.element(at: explicitContent.lowerBound, end: explicitContent.upperBound, depth: 1),
              signedData.tag == 0x30, let fields = reader.children(of: signedData, depth: 2), fields.count >= 4,
              fields[0].tag == 0x02, let version = reader.integer(fields[0]),
              fields[1].tag == 0x31, let algorithms = reader.children(of: fields[1], depth: 3),
              fields[2].tag == 0x30, let encapsulated = reader.children(of: fields[2], depth: 3),
              let typeElement = encapsulated.first, typeElement.tag == 0x06,
              let contentType = reader.objectIdentifier(typeElement) else {
            return nil
        }

        self.version = version
        self.digestAlgorithms = algorithms.compactMap { reader.algorithm($0, depth: 4) }
        self.contentType = contentType

        // eContent [0] EXPLICIT OCTET STRING OPTIONAL. The OCTET STRING may be constructed, in pieces.
        if encapsulated.count > 1, encapsulated[1].tag == 0xA0,
           let explicit = reader.children(of: encapsulated[1], depth: 4), let octets = explicit.first,
           let value = reader.octetString(octets, depth: 5) {
            self.content = Data(value)
        } else {
            self.content = nil
        }

        var certificates = [Data]()
        var signers = [CmsSignerInfo]()
        for field in fields.dropFirst(3) {
            switch field.tag {
            case 0xA0:
                // certificates [0] IMPLICIT CertificateSet.
                for certificate in reader.children(of: field, depth: 3) ?? [] {
                    certificates.append(Data(bytes[certificate.whole]))
                }
            case 0x31:
                // signerInfos SET OF SignerInfo.
                for signer in reader.children(of: field, depth: 3) ?? [] {
                    if let signerInfo = CmsSignerInfo(reader: reader, element: signer) {
                        signers.append(signerInfo)
                    }
                }
            default:
                // crls [1] IMPLICIT, or anything else.
                break
            }
        }

        self.certificates = certificates
        self.signers = signers
    }
}

/// [RFC 5652] 5.3 SignerInfo.
public struct CmsSignerInfo: Sendable {
    /// version.
    public let version: Int

    /// sid: the SignerIdentifier as stored: an IssuerAndSerialNumber SEQUENCE, or a [0] SubjectKeyIdentifier.
    public let signerIdentifier: Data

    /// digestAlgorithm's OBJECT IDENTIFIER.
    public let digestAlgorithm: String

    /// signatureAlgorithm's OBJECT IDENTIFIER, such as "1.2.840.113549.1.1.1" for RSA.
    public let signatureAlgorithm: String

    /// signature.
    public let signature: Data

    /// sid, read: the signer's certificate by issuer and serial number, or by subject key identifier. Nil if it can't be read.
    public let certificateIdentifier: CmsRecipientIdentifier?

    /// signatureAlgorithm with its parameters, which for RSASSA-PSS give the hash.
    public let signatureAlgorithmIdentifier: CmsAlgorithmIdentifier

    /// [RFC 5652] 5.4 signedAttrs, DER encoded with the SET OF tag in place of [0] IMPLICIT. When they're present, this is
    /// what the signature covers. Nil if there are none, in which case the signature covers the content.
    public let signedAttributes: Data?

    /// [RFC 5652] 11.2 The message-digest attribute: the digest of the content, which the signed attributes carry.
    public let messageDigest: Data?

    /// [RFC 5652] 11.3 The signing-time attribute, as the signer's computer gave it.
    public let signingTime: Date?

    init?(reader: BerReader, element: BerElement) {
        guard element.tag == 0x30, let fields = reader.children(of: element, depth: 4), fields.count >= 5,
              fields[0].tag == 0x02, let version = reader.integer(fields[0]),
              let digestAlgorithm = reader.algorithm(fields[2], depth: 5) else {
            return nil
        }

        // [0] IMPLICIT signedAttrs is optional, before signatureAlgorithm.
        var index = 3
        var attributes: BerElement?
        if fields[index].tag == 0xA0 {
            attributes = fields[index]
            index += 1
        }
        guard index + 1 < fields.count, let signatureAlgorithm = CmsAlgorithmIdentifier(reader: reader, element: fields[index], depth: 5),
              fields[index + 1].tag == 0x04 || fields[index + 1].tag == 0x24,
              let signature = reader.octetString(fields[index + 1], depth: 5) else {
            return nil
        }

        self.version = version
        self.signerIdentifier = Data(reader.bytes[fields[1].whole])
        self.certificateIdentifier = CmsRecipientIdentifier(reader: reader, element: fields[1], depth: 5)
        self.digestAlgorithm = digestAlgorithm
        self.signatureAlgorithm = signatureAlgorithm.objectIdentifier
        self.signatureAlgorithmIdentifier = signatureAlgorithm
        self.signature = Data(signature)

        var messageDigest: Data?
        var signingTime: Date?
        if let attributes {
            var der = Array(reader.bytes[attributes.whole])
            der[0] = 0x31
            self.signedAttributes = Data(der)
            for attribute in reader.children(of: attributes, depth: 5) ?? [] {
                // Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
                guard let parts = reader.children(of: attribute, depth: 6), parts.count == 2, parts[0].tag == 0x06,
                      let type = reader.objectIdentifier(parts[0]), let value = reader.children(of: parts[1], depth: 7)?.first else {
                    continue
                }
                switch type {
                case "1.2.840.113549.1.9.4" where value.tag & 0xDF == 0x04:
                    messageDigest = reader.octetString(value, depth: 8).map { Data($0) }
                case "1.2.840.113549.1.9.5":
                    signingTime = reader.time(value)
                default:
                    break
                }
            }
        } else {
            self.signedAttributes = nil
        }
        self.messageDigest = messageDigest
        self.signingTime = signingTime
    }
}

public extension CmsSignedData {
    /// The certificate, as DER, that `signer` identifies, if the SignedData carries it.
    func certificate(for signer: CmsSignerInfo) -> Data? {
        guard let identifier = signer.certificateIdentifier else {
            return nil
        }
        return certificates.first { identifier.matches(certificate: $0) }
    }
}

/// [RFC 8551] 3.5.2 An opaque-signed S/MIME message: the MIME entity it signs is inside CMS SignedData.
public struct MimeOpaqueSigned: Sendable {
    /// The SignedData.
    public let signedData: CmsSignedData

    /// The signed MIME entity, or nil if the SignedData does not contain its content.
    public let content: MimeEntity?

    /// Reads CMS data: nil unless it is a SignedData that can be read.
    public init?(cms: Data) {
        guard let signedData = CmsContentInfo(data: cms)?.signedData else {
            return nil
        }

        self.signedData = signedData
        self.content = signedData.content.map { MimeEntity(data: $0) }
    }
}

public extension MimeEntity {
    /// [RFC 8551] 3.5.2 For an application/pkcs7-mime entity (or application/x-pkcs7-mime, or a .p7m file sent as
    /// application/octet-stream) holding CMS SignedData: the signed data, and the MIME entity it signs. Nil for anything else,
    /// such as an encrypted message.
    var opaqueSigned: MimeOpaqueSigned? {
        let mimeType = contentType.mimeType
        guard mimeType == "application/pkcs7-mime" || mimeType == "application/x-pkcs7-mime" ||
                (mimeType == "application/octet-stream" && filename?.lowercased().hasSuffix(".p7m") == true) else {
            return nil
        }

        return MimeOpaqueSigned(cms: decodedBody)
    }
}

// MARK: - [X.690] BER

/// A BER element: its first identifier octet, and where it and its contents are.
struct BerElement {
    /// The first identifier octet: class, constructed bit and (for low tag numbers) the tag number.
    let tag: UInt8

    /// The contents octets. For an indefinite length, up to the end-of-contents octets.
    let range: Range<Int>

    /// The whole element, from its identifier to after its contents (and end-of-contents octets).
    let whole: Range<Int>

    var isConstructed: Bool {
        return tag & 0x20 != 0
    }
}

/// A reader of BER [X.690], checking every length against the data and limiting nesting, so damaged data gives nil.
struct BerReader {
    let bytes: [UInt8]

    /// Deeper than this is not read. CMS needs fewer than 16 levels.
    static let maximumDepth = 32

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    /// [X.690] 8.1 The element at `start`, which must end by `end`.
    func element(at start: Int, end: Int, depth: Int) -> BerElement? {
        guard depth <= BerReader.maximumDepth, start >= 0, start < end, end <= bytes.count else {
            return nil
        }

        let tag = bytes[start]
        var index = start + 1
        // 8.1.2.4 High tag numbers: more identifier octets while bit 8 is set.
        if tag & 0x1F == 0x1F {
            while index < end && bytes[index] & 0x80 != 0 {
                index += 1
            }
            index += 1
        }
        guard index < end else {
            return nil
        }

        // 8.1.3 Length octets.
        let first = bytes[index]
        index += 1
        if first < 0x80 {
            let contentEnd = index + Int(first)
            guard contentEnd <= end else {
                return nil
            }

            return BerElement(tag: tag, range: index..<contentEnd, whole: start..<contentEnd)
        }

        if first == 0x80 {
            // 8.1.3.6 Indefinite length, only for constructed elements: the contents end at two zero octets.
            guard tag & 0x20 != 0 else {
                return nil
            }

            let contentStart = index
            while true {
                guard index + 1 < end else {
                    return nil
                }
                if bytes[index] == 0 && bytes[index + 1] == 0 {
                    return BerElement(tag: tag, range: contentStart..<index, whole: start..<(index + 2))
                }
                guard let child = element(at: index, end: end, depth: depth + 1) else {
                    return nil
                }

                index = child.whole.upperBound
            }
        }

        // 8.1.3.5 Long form: the length is in the next (first & 0x7F) octets.
        let count = Int(first & 0x7F)
        guard count <= 8, index + count <= end else {
            return nil
        }

        var length = 0
        for byte in bytes[index..<(index + count)] {
            guard length <= (Int.max >> 8) else {
                return nil
            }

            length = length << 8 | Int(byte)
        }
        index += count
        guard length <= end - index else {
            return nil
        }

        return BerElement(tag: tag, range: index..<(index + length), whole: start..<(index + length))
    }

    /// The elements inside a constructed element.
    func children(of element: BerElement, depth: Int) -> [BerElement]? {
        guard element.isConstructed else {
            return nil
        }

        var result = [BerElement]()
        var index = element.range.lowerBound
        while index < element.range.upperBound {
            guard let child = self.element(at: index, end: element.range.upperBound, depth: depth) else {
                return nil
            }

            result.append(child)
            index = child.whole.upperBound
        }

        return result
    }

    /// [X.690] 8.7 An OCTET STRING's value: its contents, or the values of its pieces if it is constructed.
    func octetString(_ element: BerElement, depth: Int) -> [UInt8]? {
        if !element.isConstructed {
            return Array(bytes[element.range])
        }
        guard depth <= BerReader.maximumDepth, let pieces = children(of: element, depth: depth + 1) else {
            return nil
        }

        var value = [UInt8]()
        for piece in pieces {
            guard piece.tag & 0xDF == 0x04, let pieceValue = octetString(piece, depth: depth + 1) else {
                return nil
            }

            value += pieceValue
        }

        return value
    }

    /// [X.690] 8.19 An OBJECT IDENTIFIER in dotted form.
    func objectIdentifier(_ element: BerElement) -> String? {
        let contents = bytes[element.range]
        guard !contents.isEmpty, contents.count <= 128, contents.last! & 0x80 == 0 else {
            return nil
        }

        var arcs = [UInt64]()
        var value: UInt64 = 0
        for byte in contents {
            guard value <= (UInt64.max >> 7) else {
                return nil
            }

            value = value << 7 | UInt64(byte & 0x7F)
            if byte & 0x80 == 0 {
                arcs.append(value)
                value = 0
            }
        }

        // 8.19.4 The first subidentifier holds the first two arcs.
        let first = arcs[0]
        let head: [UInt64] = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80]
        return (head + arcs.dropFirst()).map(String.init).joined(separator: ".")
    }

    /// [X.690] 8.3 A small INTEGER.
    func integer(_ element: BerElement) -> Int? {
        let contents = bytes[element.range]
        guard !contents.isEmpty, contents.count <= 4 else {
            return nil
        }

        var value = Int(Int8(bitPattern: contents.first!))
        for byte in contents.dropFirst() {
            value = value << 8 | Int(byte)
        }

        return value
    }

    /// [X.690] 8.25 UTCTime or 8.26 GeneralizedTime, as [RFC 5280] 4.1.2.5 writes them: in UTC, with seconds.
    func time(_ element: BerElement) -> Date? {
        guard let text = String(bytes: bytes[element.range], encoding: .ascii), text.hasSuffix("Z") else {
            return nil
        }
        let digits = Array(text.dropLast())
        // `isNumber` alone is also true of characters such as "²", which Int can't read.
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }
        func number(_ range: Range<Int>) -> Int {
            return Int(String(digits[range]))!
        }
        var components = DateComponents()
        let offset: Int
        switch (element.tag, digits.count) {
        case (0x17, 12):
            // 5.1.2.4 Two-digit years 50 to 99 are 1950 to 1999.
            let year = number(0..<2)
            components.year = year >= 50 ? 1900 + year : 2000 + year
            offset = 2
        case (0x18, 14):
            components.year = number(0..<4)
            offset = 4
        default:
            return nil
        }
        components.month = number(offset..<(offset + 2))
        components.day = number((offset + 2)..<(offset + 4))
        components.hour = number((offset + 4)..<(offset + 6))
        components.minute = number((offset + 6)..<(offset + 8))
        components.second = number((offset + 8)..<(offset + 10))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(from: components)
    }

    /// [RFC 5280] 4.1.1.2 An AlgorithmIdentifier's OBJECT IDENTIFIER.
    func algorithm(_ element: BerElement, depth: Int) -> String? {
        guard element.tag == 0x30, let fields = children(of: element, depth: depth), let first = fields.first, first.tag == 0x06 else {
            return nil
        }

        return objectIdentifier(first)
    }
}
