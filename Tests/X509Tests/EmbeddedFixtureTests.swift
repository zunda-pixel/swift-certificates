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
@_spi(CMS) @testable import X509
@preconcurrency import Crypto
@preconcurrency import CryptoExtras

/// Writes the input of `EmbeddedTests`, which cannot make it itself: Embedded Swift has no private keys.
final class EmbeddedFixtureTests: XCTestCase {
    func testWritesEmbeddedFixture() throws {
        guard ProcessInfo.processInfo.environment["WRITE_EMBEDDED_FIXTURE"] != nil else {
            throw XCTSkip("Set WRITE_EMBEDDED_FIXTURE to write EmbeddedTests/Sources/EmbeddedTests/Fixture.swift")
        }

        let p256Root = Issuer("P256 Root", key: P256.Signing.PrivateKey())
        let p256Intermediate = Issuer("P256 Intermediate", key: P256.Signing.PrivateKey())
        let p384Root = Issuer("P384 Root", key: P384.Signing.PrivateKey())
        let p521Root = Issuer("P521 Root", key: P521.Signing.PrivateKey())
        let rsaRoot = Issuer("RSA Root", key: try _RSA.Signing.PrivateKey(keySize: .bits2048))
        let ed25519Root = Issuer("Ed25519 Root", key: Curve25519.Signing.PrivateKey())
        // Has the name of the trusted root, and another key.
        let otherRoot = Issuer("P256 Root", key: P256.Signing.PrivateKey())
        // Sign each other, and nothing leads from them to a root.
        let loopA = Issuer("Loop A", key: P256.Signing.PrivateKey())
        let loopB = Issuer("Loop B", key: P256.Signing.PrivateKey())

        let p256LeafKey = P256.Signing.PrivateKey()
        let p256Leaf = try p256Intermediate.issue("P256 Leaf", key: p256LeafKey)
        let rsaLeafKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let rsaLeaf = try rsaRoot.issue("RSA Leaf", key: rsaLeafKey, signatureAlgorithm: .sha384WithRSAEncryption)
        let data = Array("signed content".utf8)

        let fixture: [(String, [UInt8])] = [
            ("p256Root", try p256Root.issueAuthority(p256Root).der),
            ("p256Intermediate", try p256Root.issueAuthority(p256Intermediate).der),
            ("p256Leaf", try p256Leaf.der),
            ("p384Root", try p384Root.issueAuthority(p384Root).der),
            ("p384Leaf", try p384Root.issue("P384 Leaf", key: P384.Signing.PrivateKey()).der),
            ("p521Root", try p521Root.issueAuthority(p521Root).der),
            ("p521Leaf", try p521Root.issue("P521 Leaf", key: P521.Signing.PrivateKey()).der),
            ("rsaRoot", try rsaRoot.issueAuthority(rsaRoot).der),
            ("rsaLeaf", try rsaLeaf.der),
            ("ed25519Root", try ed25519Root.issueAuthority(ed25519Root).der),
            ("ed25519Leaf", try ed25519Root.issue("Ed25519 Leaf", key: P256.Signing.PrivateKey()).der),
            ("otherRoot", try otherRoot.issueAuthority(otherRoot).der),
            ("otherRootLeaf", try otherRoot.issue("Other Leaf", key: P256.Signing.PrivateKey()).der),
            // Names the intermediate as its issuer, and the intermediate did not sign it.
            (
                "forgedLeaf",
                try Issuer("P256 Intermediate", key: P256.Signing.PrivateKey())
                    .issue("Forged Leaf", key: P256.Signing.PrivateKey()).der
            ),
            (
                "expiredLeaf",
                try p256Intermediate.issue("Expired Leaf", key: P256.Signing.PrivateKey(), notValidAfter: expired).der
            ),
            // The leaf is not a certificate authority.
            (
                "leafOfLeaf",
                try Issuer("P256 Leaf", key: p256LeafKey).issue("Leaf of Leaf", key: P256.Signing.PrivateKey()).der
            ),
            ("loopA", try loopB.issueAuthority(loopA).der),
            ("loopB", try loopA.issueAuthority(loopB).der),
            ("loopLeaf", try loopA.issue("Loop Leaf", key: P256.Signing.PrivateKey()).der),
            ("data", data),
            (
                "attachedSignature",
                try CMS.sign(
                    data,
                    signatureAlgorithm: .ecdsaWithSHA256,
                    additionalIntermediateCertificates: [try p256Root.issueAuthority(p256Intermediate)],
                    certificate: p256Leaf,
                    privateKey: Certificate.PrivateKey(p256LeafKey),
                    signingTime: Date(timeIntervalSince1970: validationTime),
                    detached: false
                )
            ),
            (
                "detachedSignature",
                try CMS.sign(
                    data,
                    signatureAlgorithm: .sha256WithRSAEncryption,
                    certificate: rsaLeaf,
                    privateKey: Certificate.PrivateKey(rsaLeafKey),
                    detached: true
                )
            ),
        ]

        var source = """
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

            // Written by `testWritesEmbeddedFixture`. Do not edit.
            // swift-format-ignore-file

            /// 2026-06-01 00:00:00 UTC. Every certificate but `expiredLeaf` is valid at this time.
            let validationYear = 2026
            let validationMonth = 6

            """
        for (name, bytes) in fixture {
            source += "let \(name): [UInt8] = [\n"
            for line in stride(from: 0, to: bytes.count, by: 24) {
                source += bytes[line..<min(line + 24, bytes.count)].map { "\($0)," }.joined() + "\n"
            }
            source += "]\n"
        }
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("EmbeddedTests/Sources/EmbeddedTests/Fixture.swift")
        try Data(source.utf8).write(to: url)
    }
}

/// 2026-06-01 00:00:00 UTC.
private let validationTime: TimeInterval = 1_780_272_000
private let notValidBefore = Date(timeIntervalSince1970: validationTime - 150 * 86_400)
private let notValidAfter = Date(timeIntervalSince1970: validationTime + 200 * 86_400)
private let expired = Date(timeIntervalSince1970: validationTime - 86_400)

private struct Issuer {
    var name: DistinguishedName
    var key: Certificate.PrivateKey

    init(_ commonName: String, key: Certificate.PrivateKey) {
        self.name = try! DistinguishedName { CommonName(commonName) }
        self.key = key
    }

    init(_ commonName: String, key: P256.Signing.PrivateKey) { self.init(commonName, key: .init(key)) }
    init(_ commonName: String, key: P384.Signing.PrivateKey) { self.init(commonName, key: .init(key)) }
    init(_ commonName: String, key: P521.Signing.PrivateKey) { self.init(commonName, key: .init(key)) }
    init(_ commonName: String, key: _RSA.Signing.PrivateKey) { self.init(commonName, key: .init(key)) }
    init(_ commonName: String, key: Curve25519.Signing.PrivateKey) { self.init(commonName, key: .init(key)) }

    func issueAuthority(_ subject: Issuer) throws -> Certificate {
        try self.issue(
            subject.name,
            key: subject.key.publicKey,
            notValidAfter: notValidAfter,
            signatureAlgorithm: self.key.defaultSignatureAlgorithm,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
            }
        )
    }

    func issue(
        _ commonName: String,
        key: P256.Signing.PrivateKey,
        notValidAfter: Date = notValidAfter
    ) throws -> Certificate {
        try self.issue(commonName, key: Certificate.PublicKey(key.publicKey), notValidAfter: notValidAfter)
    }

    func issue(_ commonName: String, key: P384.Signing.PrivateKey) throws -> Certificate {
        try self.issue(commonName, key: Certificate.PublicKey(key.publicKey))
    }

    func issue(_ commonName: String, key: P521.Signing.PrivateKey) throws -> Certificate {
        try self.issue(commonName, key: Certificate.PublicKey(key.publicKey))
    }

    func issue(
        _ commonName: String,
        key: _RSA.Signing.PrivateKey,
        signatureAlgorithm: Certificate.SignatureAlgorithm
    ) throws -> Certificate {
        try self.issue(
            commonName,
            key: Certificate.PublicKey(key.publicKey),
            signatureAlgorithm: signatureAlgorithm
        )
    }

    func issue(
        _ commonName: String,
        key: Certificate.PublicKey,
        notValidAfter: Date = notValidAfter,
        signatureAlgorithm: Certificate.SignatureAlgorithm? = nil
    ) throws -> Certificate {
        try self.issue(
            try DistinguishedName { CommonName(commonName) },
            key: key,
            notValidAfter: notValidAfter,
            signatureAlgorithm: signatureAlgorithm ?? self.key.defaultSignatureAlgorithm,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
            }
        )
    }

    func issue(
        _ subject: DistinguishedName,
        key: Certificate.PublicKey,
        notValidAfter: Date,
        signatureAlgorithm: Certificate.SignatureAlgorithm,
        extensions: Certificate.Extensions
    ) throws -> Certificate {
        try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: key,
            notValidBefore: notValidBefore,
            notValidAfter: notValidAfter,
            issuer: self.name,
            subject: subject,
            signatureAlgorithm: signatureAlgorithm,
            extensions: extensions,
            issuerPrivateKey: self.key
        )
    }
}

extension Certificate {
    fileprivate var der: [UInt8] {
        get throws {
            var serializer = DER.Serializer()
            try serializer.serialize(self)
            return serializer.serializedBytes
        }
    }
}
