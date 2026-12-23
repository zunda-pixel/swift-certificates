//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCertificates open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCertificates project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCertificates project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest
import Foundation
import SwiftASN1
@_spi(CMS) @_spi(FixedExpiryValidationTime) @testable import X509
@preconcurrency import Crypto

/// The API that takes and returns `GeneralizedTime` values has to agree with the API that uses `Date` values.
final class FoundationFreeTests: XCTestCase {
    private static let notValidBefore = Date(timeIntervalSince1970: 1_780_272_000)
    private static let notValidAfter = notValidBefore + 86_400
    private static let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
    private static let name = try! DistinguishedName { CommonName("Root") }
    private static let root = try! Certificate(
        version: .v3,
        serialNumber: .init(),
        publicKey: key.publicKey,
        notValidBefore: notValidBefore,
        notValidAfter: notValidAfter,
        issuer: name,
        subject: name,
        signatureAlgorithm: .ecdsaWithSHA256,
        extensions: try! Certificate.Extensions {
            Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
        },
        issuerPrivateKey: key
    )
    private static let leaf = try! Certificate(
        version: .v3,
        serialNumber: .init(),
        publicKey: Certificate.PublicKey(P256.Signing.PrivateKey().publicKey),
        notValidBefore: notValidBefore,
        notValidAfter: notValidAfter,
        issuer: name,
        subject: try! DistinguishedName { CommonName("Leaf") },
        signatureAlgorithm: .ecdsaWithSHA256,
        extensions: Certificate.Extensions(),
        issuerPrivateKey: key
    )

    func testValidityAsGeneralizedTime() throws {
        XCTAssertEqual(
            Self.leaf.notValidBeforeGeneralizedTime,
            try GeneralizedTime(year: 2026, month: 6, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
        )
        XCTAssertEqual(
            Self.leaf.notValidAfterGeneralizedTime,
            try GeneralizedTime(year: 2026, month: 6, day: 2, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
        )
        XCTAssertEqual(Date(Self.leaf.notValidBeforeGeneralizedTime), Self.leaf.notValidBefore)
        XCTAssertEqual(Date(Self.leaf.notValidAfterGeneralizedTime), Self.leaf.notValidAfter)
    }

    func testValidationTimeAsGeneralizedTime() async throws {
        // One second around each end of the validity period.
        for offset: TimeInterval in [-1, 0, 1, 86_399, 86_400, 86_401] {
            let date = Self.notValidBefore + offset
            var verifier = Verifier(rootCertificates: CertificateStore([Self.root])) {
                RFC5280Policy(fixedExpiryValidationTime: GeneralizedTime(date))
            }
            var reference = Verifier(rootCertificates: CertificateStore([Self.root])) {
                RFC5280Policy(fixedExpiryValidationTime: date)
            }
            let result = await verifier.validate(leaf: Self.leaf, intermediates: CertificateStore())
            let expected = await reference.validate(leaf: Self.leaf, intermediates: CertificateStore())
            XCTAssertEqual(result, expected, "\(offset)")
            if case .validCertificate = result {
                XCTAssertTrue((0...86_400).contains(offset), "\(offset)")
            } else {
                XCTAssertFalse((0...86_400).contains(offset), "\(offset)")
            }
        }
    }

    func testSigningTimeAsGeneralizedTime() throws {
        let signature = try CMS.sign(
            [1, 2, 3] as [UInt8],
            signatureAlgorithm: .ecdsaWithSHA256,
            certificate: Self.root,
            privateKey: Self.key,
            signingTime: Self.notValidBefore
        )
        let signers = try CMSSignature(derEncoded: signature).signers
        XCTAssertEqual(signers.count, 1)
        XCTAssertEqual(signers.first?.signingTime, Self.notValidBefore)
        XCTAssertEqual(signers.first?.signingGeneralizedTime, GeneralizedTime(Self.notValidBefore))

        let withoutTime = try CMS.sign(
            [1, 2, 3] as [UInt8],
            signatureAlgorithm: .ecdsaWithSHA256,
            certificate: Self.root,
            privateKey: Self.key
        )
        XCTAssertNil(try CMSSignature(derEncoded: withoutTime).signers.first?.signingGeneralizedTime)
    }
}
