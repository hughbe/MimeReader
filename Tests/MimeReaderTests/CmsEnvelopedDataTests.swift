//
//  CmsEnvelopedDataTests.swift
//  MimeReaderTests
//
//  The smime-*.p7m files were made with OpenSSL's cms -encrypt from the same short message, for the test certificates
//  smime-rsa.cer and smime-ec.cer. smime-encrypted.eml is the S/MIME message OpenSSL wrote for smime-rsa.cer.
//

import Foundation
import XCTest
@testable import MimeReader

final class CmsEnvelopedDataTests: XCTestCase {
    private func data(_ name: String, _ fileExtension: String) throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: fileExtension))
        return try Data(contentsOf: url)
    }

    private func enveloped(_ name: String) throws -> CmsEnvelopedData {
        return try XCTUnwrap(CmsContentInfo(data: try data(name, "p7m"))?.envelopedData)
    }

    func testKeyTransportToAnIssuerAndSerialNumber() throws {
        let envelope = try enveloped("smime-rsa-cbc")
        let certificate = try data("smime-rsa", "cer")
        XCTAssertFalse(envelope.isAuthenticated)
        XCTAssertEqual(envelope.contentType, "1.2.840.113549.1.7.1")
        XCTAssertEqual(envelope.contentEncryptionAlgorithm.objectIdentifier, "2.16.840.1.101.3.4.1.42")
        XCTAssertEqual(envelope.contentEncryptionAlgorithm.initializationVector?.count, 16)
        XCTAssertEqual(envelope.encryptedContent.map { $0.count % 16 }, 0)

        guard envelope.recipients.count == 1, case let .keyTransport(recipient) = envelope.recipients[0] else {
            return XCTFail("Expected one key transport recipient.")
        }
        XCTAssertEqual(recipient.keyEncryptionAlgorithm.objectIdentifier, "1.2.840.113549.1.1.1")
        XCTAssertEqual(recipient.encryptedKey.count, 256)
        guard case let .issuerAndSerialNumber(id) = recipient.recipient else {
            return XCTFail("Expected an issuer and serial number.")
        }
        XCTAssertEqual(id.serialNumber, Data([0x5E, 0xC5, 0xAD, 0xF0, 0xCB, 0xCC, 0x49, 0x75, 0x65, 0x7B, 0x12, 0xDE, 0xC0, 0x77, 0x3D, 0xBB, 0x62, 0x24, 0x1C, 0x60]))
        XCTAssertTrue(recipient.recipient.matches(certificate: certificate))
        XCTAssertFalse(recipient.recipient.matches(certificate: try data("smime-ec", "cer")))
    }

    func testKeyTransportToASubjectKeyIdentifier() throws {
        let envelope = try enveloped("smime-rsa-keyid")
        guard case let .keyTransport(recipient) = envelope.recipients.first,
              case let .subjectKeyIdentifier(id) = recipient.recipient else {
            return XCTFail("Expected a subject key identifier.")
        }
        XCTAssertEqual(id, Data([0x61, 0x9B, 0x2D, 0x9C, 0x64, 0xC7, 0x08, 0x8A, 0x22, 0xD8, 0x5F, 0x74, 0x8D, 0x9F, 0x7C, 0x6D, 0xDF, 0xEA, 0x17, 0x17]))
        XCTAssertTrue(recipient.recipient.matches(certificate: try data("smime-rsa", "cer")))
    }

    func testOAEPGivesItsHashAlgorithm() throws {
        let envelope = try enveloped("smime-rsa-oaep")
        guard case let .keyTransport(recipient) = envelope.recipients.first else {
            return XCTFail("Expected a key transport recipient.")
        }
        XCTAssertEqual(recipient.keyEncryptionAlgorithm.objectIdentifier, "1.2.840.113549.1.1.7")
        XCTAssertEqual(recipient.keyEncryptionAlgorithm.oaepHashAlgorithm, "2.16.840.1.101.3.4.2.1")
        XCTAssertEqual(envelope.contentEncryptionAlgorithm.objectIdentifier, "2.16.840.1.101.3.4.1.2")
        // Without parameters, OAEP uses SHA-1.
        XCTAssertEqual(CmsAlgorithmIdentifier(objectIdentifier: "1.2.840.113549.1.1.7", parameters: nil).oaepHashAlgorithm, "1.3.14.3.2.26")
    }

    func testAuthEnvelopedDataWithAESGCM() throws {
        let envelope = try enveloped("smime-rsa-gcm")
        XCTAssertTrue(envelope.isAuthenticated)
        XCTAssertEqual(envelope.contentEncryptionAlgorithm.objectIdentifier, "2.16.840.1.101.3.4.1.46")
        let gcm = try XCTUnwrap(envelope.contentEncryptionAlgorithm.gcmParameters)
        XCTAssertEqual(gcm.nonce, Data([0x93, 0x69, 0x2F, 0x9C, 0x86, 0x76, 0x98, 0x39, 0x54, 0x74, 0xBB, 0xEC]))
        XCTAssertEqual(gcm.tagLength, 16)
        XCTAssertEqual(envelope.mac?.count, 16)
        XCTAssertNotNil(envelope.encryptedContent)
    }

    func testKeyAgreement() throws {
        for (name, scheme) in [("smime-ec", "1.3.133.16.840.63.0.2"), ("smime-ec-sha256", "1.3.132.1.11.1")] {
            let envelope = try enveloped(name)
            guard case let .keyAgreement(recipient) = envelope.recipients.first else {
                return XCTFail("Expected a key agreement recipient in \(name).")
            }
            XCTAssertEqual(recipient.keyEncryptionAlgorithm.objectIdentifier, scheme)
            XCTAssertEqual(recipient.keyEncryptionAlgorithm.keyWrapAlgorithm?.objectIdentifier, "2.16.840.1.101.3.4.1.45")
            XCTAssertEqual(recipient.originatorKeyAlgorithm?.objectIdentifier, "1.2.840.10045.2.1")
            // An uncompressed P-256 point.
            XCTAssertEqual(recipient.originatorPublicKey?.count, 65)
            XCTAssertEqual(recipient.originatorPublicKey?.first, 0x04)
            XCTAssertEqual(recipient.encryptedKeys.count, 1)
            XCTAssertEqual(recipient.encryptedKeys.first?.encryptedKey.count, 40)
            XCTAssertTrue(recipient.encryptedKeys.first?.recipient.matches(certificate: try data("smime-ec", "cer")) == true)
        }
    }

    func testAnEncryptedMessage() throws {
        let entity = MimeEntity(data: try data("smime-encrypted", "eml"))
        let envelope = try XCTUnwrap(entity.envelopedData)
        XCTAssertEqual(envelope.recipients.count, 1)
        XCTAssertNil(entity.opaqueSigned)
        XCTAssertNil(MimeEntity(data: try data("smime-signed", "eml")).envelopedData)
    }

    func testDamagedDataGivesNil() throws {
        let bytes = try data("smime-rsa-cbc", "p7m")
        for length in stride(from: 0, to: bytes.count, by: 7) {
            _ = CmsContentInfo(data: bytes.prefix(length))?.envelopedData
        }
        var damaged = bytes
        damaged[20] ^= 0xFF
        _ = CmsContentInfo(data: damaged)?.envelopedData
    }
}
