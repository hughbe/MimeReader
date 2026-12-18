//
//  CmsEnvelopedData.swift
//  MimeReader
//

import Foundation

/// [RFC 5652] 6.1 EnvelopedData, or [RFC 5083] 2.1 AuthEnvelopedData: an encrypted S/MIME message ([RFC 8551] 3.3).
///
/// MimeReader reads the structure: who the message is encrypted for, the content-encryption key encrypted for each of them,
/// and the encrypted content. It doesn't decrypt anything. A program decrypts the content-encryption key with the
/// recipient's private key, then the content with that key, and reads the result as a MIME entity.
public struct CmsEnvelopedData: Sendable {
    /// version.
    public let version: Int

    /// Whether this is an AuthEnvelopedData, whose content is encrypted with an authenticated cipher such as AES-GCM and
    /// has a ``mac``.
    public let isAuthenticated: Bool

    /// recipientInfos: one entry for each recipient, or for each of a recipient's keys.
    public let recipients: [CmsRecipientInfo]

    /// The type of the encrypted content, usually "1.2.840.113549.1.7.1" (data).
    public let contentType: String

    /// contentEncryptionAlgorithm, such as AES-256-CBC with its initialization vector.
    public let contentEncryptionAlgorithm: CmsAlgorithmIdentifier

    /// encryptedContent, or nil if it is detached (not in the EnvelopedData).
    public let encryptedContent: Data?

    /// For an AuthEnvelopedData: authAttrs, DER encoded with the SET OF tag, which is the additional authenticated data
    /// for the cipher ([RFC 5083] 2.2). Nil if there are none.
    public let authenticatedAttributes: Data?

    /// For an AuthEnvelopedData: the message authentication code, which for AES-GCM is the authentication tag.
    public let mac: Data?

    init?(bytes: [UInt8], explicitContent: Range<Int>, isAuthenticated: Bool) {
        let reader = BerReader(bytes)
        guard let sequence = reader.element(at: explicitContent.lowerBound, end: explicitContent.upperBound, depth: 1),
              sequence.tag == 0x30, let fields = reader.children(of: sequence, depth: 2), fields.count >= 3,
              fields[0].tag == 0x02, let version = reader.integer(fields[0]) else {
            return nil
        }

        // originatorInfo [0] IMPLICIT is optional, before recipientInfos.
        var index = 1
        if fields[index].tag == 0xA0 {
            index += 1
        }
        guard index + 1 < fields.count, fields[index].tag == 0x31,
              let recipientElements = reader.children(of: fields[index], depth: 3),
              fields[index + 1].tag == 0x30, let contentInfo = reader.children(of: fields[index + 1], depth: 3),
              contentInfo.count >= 2, contentInfo[0].tag == 0x06, let contentType = reader.objectIdentifier(contentInfo[0]),
              let algorithm = CmsAlgorithmIdentifier(reader: reader, element: contentInfo[1], depth: 4) else {
            return nil
        }

        self.version = version
        self.isAuthenticated = isAuthenticated
        self.recipients = recipientElements.map { CmsRecipientInfo(reader: reader, element: $0) }
        self.contentType = contentType
        self.contentEncryptionAlgorithm = algorithm

        // encryptedContent [0] IMPLICIT OCTET STRING OPTIONAL: primitive (0x80) or constructed in pieces (0xA0).
        if contentInfo.count > 2, contentInfo[2].tag & 0xDF == 0x80 {
            let octets = BerElement(tag: contentInfo[2].isConstructed ? 0x24 : 0x04, range: contentInfo[2].range, whole: contentInfo[2].whole)
            self.encryptedContent = reader.octetString(octets, depth: 4).map { Data($0) }
        } else {
            self.encryptedContent = nil
        }

        var authenticatedAttributes: Data?
        var mac: Data?
        for field in fields.dropFirst(index + 2) {
            switch field.tag {
            case 0xA1 where isAuthenticated:
                // authAttrs [1] IMPLICIT: authenticated with the SET OF tag in its place.
                var der = Array(bytes[field.whole])
                der[0] = 0x31
                authenticatedAttributes = Data(der)
            case 0x04, 0x24:
                mac = reader.octetString(field, depth: 3).map { Data($0) }
            default:
                // unprotectedAttrs or unauthAttrs.
                break
            }
        }
        self.authenticatedAttributes = authenticatedAttributes
        self.mac = isAuthenticated ? mac : nil
    }
}

/// [RFC 5280] 4.1.1.2 AlgorithmIdentifier: an algorithm and its parameters.
public struct CmsAlgorithmIdentifier: Sendable, Hashable {
    /// algorithm, in dotted form, such as "2.16.840.1.101.3.4.1.42" for AES-256-CBC.
    public let objectIdentifier: String

    /// parameters, DER encoded, or nil if they are absent or NULL.
    public let parameters: Data?

    public init(objectIdentifier: String, parameters: Data?) {
        self.objectIdentifier = objectIdentifier
        self.parameters = parameters
    }

    init?(reader: BerReader, element: BerElement, depth: Int) {
        guard element.tag == 0x30, let fields = reader.children(of: element, depth: depth), let first = fields.first,
              first.tag == 0x06, let objectIdentifier = reader.objectIdentifier(first) else {
            return nil
        }
        self.objectIdentifier = objectIdentifier
        if fields.count > 1, fields[1].tag != 0x05 {
            self.parameters = Data(reader.bytes[fields[1].whole])
        } else {
            self.parameters = nil
        }
    }

    /// For a CBC cipher, such as AES-CBC or DES-EDE3-CBC: the initialization vector, which is the parameters' OCTET STRING.
    public var initializationVector: Data? {
        guard let parameters else {
            return nil
        }
        let reader = BerReader([UInt8](parameters))
        guard let element = reader.element(at: 0, end: reader.bytes.count, depth: 0), element.tag & 0xDF == 0x04 else {
            return nil
        }
        return reader.octetString(element, depth: 1).map { Data($0) }
    }

    /// For AES-GCM ([RFC 5084] 3.2): the nonce and the length of the authentication tag in bytes, which is 12 if the
    /// parameters don't give it.
    public var gcmParameters: (nonce: Data, tagLength: Int)? {
        guard let parameters else {
            return nil
        }
        let reader = BerReader([UInt8](parameters))
        guard let element = reader.element(at: 0, end: reader.bytes.count, depth: 0), element.tag == 0x30,
              let fields = reader.children(of: element, depth: 1), let first = fields.first, first.tag & 0xDF == 0x04,
              let nonce = reader.octetString(first, depth: 2) else {
            return nil
        }
        var tagLength = 12
        if fields.count > 1, fields[1].tag == 0x02, let value = reader.integer(fields[1]) {
            tagLength = value
        }
        return (Data(nonce), tagLength)
    }

    /// For RSAES-OAEP ([RFC 8017] A.2.1): the hash algorithm's OBJECT IDENTIFIER, which is SHA-1 ("1.3.14.3.2.26") if the
    /// parameters don't give one.
    public var oaepHashAlgorithm: String {
        guard let parameters else {
            return "1.3.14.3.2.26"
        }
        let reader = BerReader([UInt8](parameters))
        guard let element = reader.element(at: 0, end: reader.bytes.count, depth: 0), element.tag == 0x30,
              let fields = reader.children(of: element, depth: 1),
              let hash = fields.first(where: { $0.tag == 0xA0 }), let inner = reader.children(of: hash, depth: 2)?.first,
              let algorithm = reader.algorithm(inner, depth: 3) else {
            return "1.3.14.3.2.26"
        }
        return algorithm
    }

    /// For key agreement ([RFC 5753] 3.1.1): the key wrap algorithm in the parameters, such as AES-256 key wrap.
    public var keyWrapAlgorithm: CmsAlgorithmIdentifier? {
        guard let parameters else {
            return nil
        }
        let reader = BerReader([UInt8](parameters))
        guard let element = reader.element(at: 0, end: reader.bytes.count, depth: 0) else {
            return nil
        }
        return CmsAlgorithmIdentifier(reader: reader, element: element, depth: 1)
    }
}

/// [RFC 5652] 10.2.4 IssuerAndSerialNumber: a certificate, by who issued it and its serial number.
public struct CmsIssuerAndSerialNumber: Sendable, Hashable {
    /// issuer: the issuer's Name, DER encoded.
    public let issuer: Data

    /// serialNumber: the INTEGER's contents octets.
    public let serialNumber: Data

    public init(issuer: Data, serialNumber: Data) {
        self.issuer = issuer
        self.serialNumber = serialNumber
    }

    init?(reader: BerReader, element: BerElement, depth: Int) {
        guard element.tag == 0x30, let fields = reader.children(of: element, depth: depth), fields.count >= 2,
              fields[0].tag == 0x30, fields[1].tag == 0x02 else {
            return nil
        }
        self.issuer = Data(reader.bytes[fields[0].whole])
        self.serialNumber = CmsIssuerAndSerialNumber.trimmed(reader.bytes[fields[1].range])
    }

    /// The issuer and serial number of an X.509 certificate ([RFC 5280] 4.1), given as DER.
    public init?(certificate: Data) {
        let reader = BerReader([UInt8](certificate))
        guard let fields = CmsIssuerAndSerialNumber.tbsFields(reader) else {
            return nil
        }
        // version [0] EXPLICIT is optional, before serialNumber.
        let index = fields[0].tag == 0xA0 ? 1 : 0
        guard index + 2 < fields.count, fields[index].tag == 0x02, fields[index + 2].tag == 0x30 else {
            return nil
        }
        self.issuer = Data(reader.bytes[fields[index + 2].whole])
        self.serialNumber = CmsIssuerAndSerialNumber.trimmed(reader.bytes[fields[index].range])
    }

    /// The fields of a certificate's TBSCertificate.
    static func tbsFields(_ reader: BerReader) -> [BerElement]? {
        guard let certificate = reader.element(at: 0, end: reader.bytes.count, depth: 0), certificate.tag == 0x30,
              let parts = reader.children(of: certificate, depth: 1), let tbs = parts.first, tbs.tag == 0x30,
              let fields = reader.children(of: tbs, depth: 2), !fields.isEmpty else {
            return nil
        }
        return fields
    }

    /// An INTEGER's contents without the leading zero octets that keep it positive, so that serial numbers compare equal
    /// however they were written.
    private static func trimmed(_ contents: ArraySlice<UInt8>) -> Data {
        var contents = contents
        while contents.count > 1, contents.first == 0 {
            contents = contents.dropFirst()
        }
        return Data(contents)
    }
}

/// [RFC 5652] 6.2.1 RecipientIdentifier: the certificate whose key the content-encryption key is encrypted for.
public enum CmsRecipientIdentifier: Sendable, Hashable {
    case issuerAndSerialNumber(CmsIssuerAndSerialNumber)
    /// The certificate's subject key identifier ([RFC 5280] 4.2.1.2).
    case subjectKeyIdentifier(Data)

    init?(reader: BerReader, element: BerElement, depth: Int) {
        if element.tag == 0x30, let issuerAndSerialNumber = CmsIssuerAndSerialNumber(reader: reader, element: element, depth: depth) {
            self = .issuerAndSerialNumber(issuerAndSerialNumber)
        } else if element.tag & 0xDF == 0x80, let value = reader.octetString(BerElement(tag: element.isConstructed ? 0x24 : 0x04, range: element.range, whole: element.whole), depth: depth) {
            // [0] IMPLICIT SubjectKeyIdentifier.
            self = .subjectKeyIdentifier(Data(value))
        } else if element.tag == 0xA0, let fields = reader.children(of: element, depth: depth), let first = fields.first,
                  first.tag & 0xDF == 0x04, let value = reader.octetString(first, depth: depth + 1) {
            // [0] IMPLICIT RecipientKeyIdentifier, in key agreement: its first field is the subject key identifier.
            self = .subjectKeyIdentifier(Data(value))
        } else {
            return nil
        }
    }

    /// Whether this identifies an X.509 certificate, given as DER.
    public func matches(certificate: Data) -> Bool {
        switch self {
        case let .issuerAndSerialNumber(value):
            return CmsIssuerAndSerialNumber(certificate: certificate) == value
        case let .subjectKeyIdentifier(value):
            return CmsRecipientIdentifier.subjectKeyIdentifier(ofCertificate: certificate) == value
        }
    }

    /// The subject key identifier extension (2.5.29.14) of an X.509 certificate, given as DER.
    public static func subjectKeyIdentifier(ofCertificate certificate: Data) -> Data? {
        let reader = BerReader([UInt8](certificate))
        guard let fields = CmsIssuerAndSerialNumber.tbsFields(reader),
              let extensionsField = fields.first(where: { $0.tag == 0xA3 }),
              let extensionsSequence = reader.children(of: extensionsField, depth: 3)?.first,
              let extensions = reader.children(of: extensionsSequence, depth: 4) else {
            return nil
        }
        for item in extensions {
            guard let parts = reader.children(of: item, depth: 5), let id = parts.first, id.tag == 0x06,
                  reader.objectIdentifier(id) == "2.5.29.14", let value = parts.last, value.tag == 0x04 else {
                continue
            }
            // extnValue is an OCTET STRING holding the KeyIdentifier OCTET STRING.
            let inner = BerReader(Array(reader.bytes[value.range]))
            guard let keyIdentifier = inner.element(at: 0, end: inner.bytes.count, depth: 0), keyIdentifier.tag == 0x04 else {
                return nil
            }
            return Data(inner.bytes[keyIdentifier.range])
        }
        return nil
    }
}

/// [RFC 5652] 6.2 RecipientInfo: how the content-encryption key is given to one recipient.
public enum CmsRecipientInfo: Sendable {
    /// ktri: the key encrypted with the recipient's public key, usually RSA.
    case keyTransport(CmsKeyTransportRecipient)
    /// kari: the key wrapped with a key agreed from the sender's and recipient's keys, usually elliptic curve
    /// Diffie-Hellman.
    case keyAgreement(CmsKeyAgreementRecipient)
    /// kekri, pwri, ori, or one that couldn't be read: the first identifier octet.
    case other(tag: UInt8)

    init(reader: BerReader, element: BerElement) {
        if element.tag == 0x30, let value = CmsKeyTransportRecipient(reader: reader, element: element) {
            self = .keyTransport(value)
        } else if element.tag == 0xA1, let value = CmsKeyAgreementRecipient(reader: reader, element: element) {
            self = .keyAgreement(value)
        } else {
            self = .other(tag: element.tag)
        }
    }
}

/// [RFC 5652] 6.2.1 KeyTransRecipientInfo.
public struct CmsKeyTransportRecipient: Sendable {
    public let version: Int
    /// rid: the recipient's certificate.
    public let recipient: CmsRecipientIdentifier
    /// keyEncryptionAlgorithm: rsaEncryption ("1.2.840.113549.1.1.1", PKCS #1 v1.5) or RSAES-OAEP ("1.2.840.113549.1.1.7").
    public let keyEncryptionAlgorithm: CmsAlgorithmIdentifier
    /// encryptedKey: the content-encryption key, encrypted with the recipient's public key.
    public let encryptedKey: Data

    init?(reader: BerReader, element: BerElement) {
        guard let fields = reader.children(of: element, depth: 4), fields.count >= 4,
              fields[0].tag == 0x02, let version = reader.integer(fields[0]),
              let recipient = CmsRecipientIdentifier(reader: reader, element: fields[1], depth: 5),
              let algorithm = CmsAlgorithmIdentifier(reader: reader, element: fields[2], depth: 5),
              fields[3].tag & 0xDF == 0x04, let key = reader.octetString(fields[3], depth: 5) else {
            return nil
        }
        self.version = version
        self.recipient = recipient
        self.keyEncryptionAlgorithm = algorithm
        self.encryptedKey = Data(key)
    }
}

/// [RFC 5652] 6.2.2 KeyAgreeRecipientInfo.
public struct CmsKeyAgreementRecipient: Sendable {
    public let version: Int
    /// The sender's ephemeral public key ([RFC 5753] 3.1.1): the BIT STRING's bits, which for elliptic curves is the point
    /// in X9.62 form. Nil if the sender is identified by a certificate instead.
    public let originatorPublicKey: Data?
    /// The algorithm of ``originatorPublicKey``, such as id-ecPublicKey with its curve.
    public let originatorKeyAlgorithm: CmsAlgorithmIdentifier?
    /// ukm: user keying material, which goes into the key derivation.
    public let userKeyingMaterial: Data?
    /// keyEncryptionAlgorithm: the key agreement and derivation scheme, such as dhSinglePass-stdDH-sha256kdf-scheme, with
    /// the key wrap algorithm as its parameters (``CmsAlgorithmIdentifier/keyWrapAlgorithm``).
    public let keyEncryptionAlgorithm: CmsAlgorithmIdentifier
    /// recipientEncryptedKeys: each recipient's certificate and the content-encryption key wrapped for them.
    public let encryptedKeys: [(recipient: CmsRecipientIdentifier, encryptedKey: Data)]

    init?(reader: BerReader, element: BerElement) {
        guard let fields = reader.children(of: element, depth: 4), fields.count >= 4,
              fields[0].tag == 0x02, let version = reader.integer(fields[0]), fields[1].tag == 0xA0,
              let originator = reader.children(of: fields[1], depth: 5)?.first else {
            return nil
        }
        self.version = version

        // originator [0] EXPLICIT: an OriginatorPublicKey is [1] IMPLICIT SEQUENCE { algorithm, publicKey BIT STRING }.
        if originator.tag == 0xA1, let parts = reader.children(of: originator, depth: 6), parts.count == 2,
           parts[1].tag == 0x03, parts[1].range.count > 1 {
            self.originatorKeyAlgorithm = CmsAlgorithmIdentifier(reader: reader, element: parts[0], depth: 7)
            self.originatorPublicKey = Data(reader.bytes[(parts[1].range.lowerBound + 1)..<parts[1].range.upperBound])
        } else {
            self.originatorKeyAlgorithm = nil
            self.originatorPublicKey = nil
        }

        // ukm [1] EXPLICIT is optional, before keyEncryptionAlgorithm.
        var index = 2
        if fields[index].tag == 0xA1 {
            self.userKeyingMaterial = reader.children(of: fields[index], depth: 5)?.first.flatMap { reader.octetString($0, depth: 6) }.map { Data($0) }
            index += 1
        } else {
            self.userKeyingMaterial = nil
        }
        guard index + 1 < fields.count, let algorithm = CmsAlgorithmIdentifier(reader: reader, element: fields[index], depth: 5),
              fields[index + 1].tag == 0x30, let keys = reader.children(of: fields[index + 1], depth: 5) else {
            return nil
        }
        self.keyEncryptionAlgorithm = algorithm
        self.encryptedKeys = keys.compactMap { key in
            guard let parts = reader.children(of: key, depth: 6), parts.count == 2,
                  let recipient = CmsRecipientIdentifier(reader: reader, element: parts[0], depth: 7),
                  parts[1].tag & 0xDF == 0x04, let value = reader.octetString(parts[1], depth: 7) else {
                return nil
            }
            return (recipient, Data(value))
        }
    }
}

public extension CmsContentInfo {
    /// [RFC 5652] 6 The EnvelopedData, or [RFC 5083] the AuthEnvelopedData, if this is one that can be read.
    var envelopedData: CmsEnvelopedData? {
        guard kind == .envelopedData || kind == .authEnvelopedData, let range = contentRange else {
            return nil
        }
        return CmsEnvelopedData(bytes: [UInt8](data), explicitContent: range, isAuthenticated: kind == .authEnvelopedData)
    }
}

public extension MimeEntity {
    /// [RFC 8551] 3.3 For an application/pkcs7-mime entity (or application/x-pkcs7-mime, or a .p7m file sent as
    /// application/octet-stream) holding CMS EnvelopedData or AuthEnvelopedData: the encrypted message. Nil for anything
    /// else, such as a signed message.
    var envelopedData: CmsEnvelopedData? {
        let mimeType = contentType.mimeType
        guard mimeType == "application/pkcs7-mime" || mimeType == "application/x-pkcs7-mime" ||
                (mimeType == "application/octet-stream" && filename?.lowercased().hasSuffix(".p7m") == true) else {
            return nil
        }
        return CmsContentInfo(data: decodedBody)?.envelopedData
    }
}
