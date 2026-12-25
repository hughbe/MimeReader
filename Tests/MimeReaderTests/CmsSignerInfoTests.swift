//
//  CmsSignerInfoTests.swift
//  MimeReaderTests
//
//  The smime-signed-*.eml messages were made with OpenSSL's cms -sign for the test certificate smime-dana.cer:
//  "detached" with the usual signed attributes, "noattr" without any, "pss" with RSASSA-PSS, and "ecdsa" with a P-256 key.
//

#if canImport(CryptoKit)
import CryptoKit
#endif
import Foundation
import XCTest
@testable import MimeReader

final class CmsSignerInfoTests: XCTestCase {
    private func data(_ name: String, _ fileExtension: String) throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: fileExtension))
        return try Data(contentsOf: url)
    }

    private func signed(_ name: String) throws -> (MimeSigned, CmsSignedData, CmsSignerInfo) {
        let signed = try XCTUnwrap(MimeEntity(data: try data(name, "eml")).signed)
        let signedData = try XCTUnwrap(CmsContentInfo(data: signed.signature.decodedBody)?.signedData)
        return (signed, signedData, try XCTUnwrap(signedData.signers.first))
    }

    func testSignedAttributes() throws {
        let (signed, signedData, signer) = try signed("smime-signed-detached")
        let attributes = try XCTUnwrap(signer.signedAttributes)
        XCTAssertEqual(attributes.first, 0x31)
        #if canImport(CryptoKit)
        XCTAssertEqual(signer.messageDigest, Data(SHA256.hash(data: signed.signedData)))
        #else
        XCTAssertEqual(signer.messageDigest?.count, 32)
        _ = signed
        #endif
        XCTAssertEqual(signer.digestAlgorithm, "2.16.840.1.101.3.4.2.1")
        let signingTime = try XCTUnwrap(signer.signingTime)
        XCTAssertGreaterThan(signingTime, Date(timeIntervalSince1970: 1_797_000_000))
        XCTAssertEqual(signedData.certificate(for: signer), try data("smime-dana", "cer"))
        XCTAssertEqual(signer.signatureAlgorithmIdentifier.objectIdentifier, signer.signatureAlgorithm)
    }

    /// A signing time holding a byte that isn't a digit is no time, including one that's a number in Latin-1, such as "²".
    func testSigningTimeWithAnotherCharacter() throws {
        let (signed, _, signer) = try signed("smime-signed-detached")
        XCTAssertNotNil(signer.signingTime)
        // The signingTime attribute's type, then a SET holding a UTCTime of 13 bytes.
        let attribute = Data([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05, 0x31, 0x0F, 0x17, 0x0D])
        let signature = signed.signature.decodedBody
        let time = try XCTUnwrap(signature.range(of: attribute)).upperBound
        for byte in [0xB2, 0xBD, 0x2F, 0x3A, 0x61] as [UInt8] {
            for offset in [0, 6, 11] {
                var damaged = signature
                damaged[time + offset] = byte
                let read = try XCTUnwrap(CmsContentInfo(data: damaged)?.signedData?.signers.first)
                XCTAssertNil(read.signingTime, "\(byte) at \(offset)")
            }
        }
    }

    func testNoSignedAttributes() throws {
        let (_, _, signer) = try signed("smime-signed-noattr")
        XCTAssertNil(signer.signedAttributes)
        XCTAssertNil(signer.messageDigest)
        XCTAssertNil(signer.signingTime)
    }

    func testSignatureAlgorithms() throws {
        XCTAssertEqual(try signed("smime-signed-pss").2.signatureAlgorithm, "1.2.840.113549.1.1.10")
        XCTAssertNotNil(try signed("smime-signed-pss").2.signatureAlgorithmIdentifier.parameters)
        XCTAssertEqual(try signed("smime-signed-ecdsa").2.signatureAlgorithm, "1.2.840.10045.4.3.2")
    }
}
