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
import Crypto
import CryptoExtras
import Foundation
import XCTest

@testable import _PureSwiftCrypto

final class PureSwiftCryptoTests: XCTestCase {
    private struct SeededGenerator: RandomNumberGenerator {
        var state: UInt64

        mutating func next() -> UInt64 {
            // SplitMix64
            self.state &+= 0x9e37_79b9_7f4a_7c15
            var value = self.state
            value = (value ^ value >> 30) &* 0xbf58_476d_1ce4_e5b9
            value = (value ^ value >> 27) &* 0x94d0_49bb_1331_11eb
            return value ^ value >> 31
        }

        mutating func bytes(_ count: Int) -> [UInt8] {
            (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &self) }
        }
    }

    // MARK: Hash functions

    func testHashesOfKnownMessages() throws {
        let abc = Array("abc".utf8)[...]
        XCTAssertEqual(
            DigestAlgorithm.insecureSHA1.hash(abc),
            [UInt8](hex: "a9993e364706816aba3e25717850c26c9cd0d89d")
        )
        XCTAssertEqual(
            DigestAlgorithm.sha256.hash(abc),
            [UInt8](hex: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        )
        XCTAssertEqual(
            DigestAlgorithm.sha384.hash(abc),
            [UInt8](
                hex: "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                    + "8086072ba1e7cc2358baeca134c825a7"
            )
        )
        XCTAssertEqual(
            DigestAlgorithm.sha512.hash(abc),
            [UInt8](
                hex: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        )
    }

    func testHashesMatchSwiftCrypto() {
        var generator = SeededGenerator(state: 1)
        // Every length around the block sizes of 64 and 128 bytes, then some long messages.
        let lengths = Array(0...300) + [1000, 4095, 4096, 4097, 65_537]
        for length in lengths {
            let message = generator.bytes(length)
            XCTAssertEqual(DigestAlgorithm.insecureSHA1.hash(message[...]), Array(Insecure.SHA1.hash(data: message)))
            XCTAssertEqual(DigestAlgorithm.sha256.hash(message[...]), Array(Crypto.SHA256.hash(data: message)))
            XCTAssertEqual(DigestAlgorithm.sha384.hash(message[...]), Array(Crypto.SHA384.hash(data: message)))
            XCTAssertEqual(DigestAlgorithm.sha512.hash(message[...]), Array(Crypto.SHA512.hash(data: message)))
        }
    }

    func testHashOfSliceInTheMiddleOfAnArray() {
        let message = [UInt8](repeating: 7, count: 500)
        XCTAssertEqual(
            DigestAlgorithm.sha256.hash(message[100..<400]),
            Array(Crypto.SHA256.hash(data: message[100..<400]))
        )
        XCTAssertEqual(
            DigestAlgorithm.sha512.hash(message[100..<400]),
            Array(Crypto.SHA512.hash(data: message[100..<400]))
        )
    }

    // MARK: Curves

    func testGeneratorsAreOnTheirCurvesAndHaveTheOrderOfTheGroup() throws {
        for curve in [EllipticCurve.p256, .p384, .p521] {
            let arithmetic = CurveArithmetic(curve)
            let parameters = curve.parameters
            let x = try XCTUnwrap([UInt8](hex: parameters.x))
            let y = try XCTUnwrap([UInt8](hex: parameters.y))
            let generator = try XCTUnwrap(arithmetic.point(x: x[...], y: y[...]))

            let zero = [UInt32](repeating: 0, count: arithmetic.order.limbCount)
            XCTAssertTrue(arithmetic.isInfinity(arithmetic.combination(arithmetic.order.limbs, zero, generator)))
            XCTAssertTrue(arithmetic.isInfinity(arithmetic.combination(zero, arithmetic.order.limbs, generator)))

            var one = zero
            one[0] = 1
            XCTAssertEqual(
                arithmetic.affineX(arithmetic.combination(one, zero, generator)),
                arithmetic.field.number(bigEndian: x[...])
            )
            // The generator plus itself goes through the doubling inside the addition.
            XCTAssertEqual(
                arithmetic.affineX(arithmetic.combination(one, one, generator)),
                arithmetic.affineX(arithmetic.double(generator))
            )
        }
    }

    func testPublicKeysOffTheCurveAreRejected() throws {
        var generator = SeededGenerator(state: 2)
        for curve in [EllipticCurve.p256, .p384, .p521] {
            let count = curve.coordinateByteCount
            let parameters = curve.parameters
            let x = try XCTUnwrap([UInt8](hex: parameters.x))
            let y = try XCTUnwrap([UInt8](hex: parameters.y))
            let prime = try XCTUnwrap([UInt8](hex: parameters.p))
            XCTAssertNotNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + x + y)[...]))

            // Compressed, hybrid and infinity.
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([2] + x)[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([3] + x)[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([6] + x + y)[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: [0]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: []))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + x + y + [0])[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + x + y).dropLast()))

            // Zero, and coordinates that are not below the prime.
            let zero = [UInt8](repeating: 0, count: count)
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + zero + zero)[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + prime + y)[...]))
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + x + prime)[...]))
            let all = [UInt8](repeating: 0xff, count: count)
            XCTAssertNil(ECDSAPublicKey(curve: curve, x963Representation: ([4] + all + all)[...]))

            for _ in 0..<50 {
                let point = [4] + generator.bytes(2 * count)
                let ours = ECDSAPublicKey(curve: curve, x963Representation: point[...]) != nil
                let theirs: Bool
                switch curve {
                case .p256: theirs = (try? P256.Signing.PublicKey(x963Representation: point)) != nil
                case .p384: theirs = (try? P384.Signing.PublicKey(x963Representation: point)) != nil
                case .p521: theirs = (try? P521.Signing.PublicKey(x963Representation: point)) != nil
                }
                XCTAssertEqual(ours, theirs)
                XCTAssertFalse(ours)
            }
        }
    }

    // MARK: ECDSA

    private struct ECDSAVectors: Decodable {
        struct Group: Decodable {
            struct Key: Decodable {
                var uncompressed: String
            }
            struct Test: Decodable {
                var tcId: Int
                var msg: String
                var sig: String
                var result: String
            }
            var publicKey: Key
            var sha: String
            var tests: [Test]
        }
        var numberOfTests: Int
        var testGroups: [Group]
    }

    private func vectors<Vectors: Decodable>(_ name: String, as type: Vectors.Type) throws -> Vectors {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Wycheproof Vectors")
        )
        return try JSONDecoder().decode(type, from: Data(contentsOf: url))
    }

    private func digestAlgorithm(_ name: String) throws -> DigestAlgorithm {
        switch name {
        case "SHA-256": return .sha256
        case "SHA-384": return .sha384
        case "SHA-512": return .sha512
        default: throw XCTSkip("unknown hash function \(name)")
        }
    }

    func testECDSAVectorsOfWycheproof() throws {
        let files: [(String, EllipticCurve)] = [
            ("ecdsa_secp256r1_sha256_p1363_test", .p256),
            ("ecdsa_secp256r1_sha512_p1363_test", .p256),
            ("ecdsa_secp384r1_sha384_p1363_test", .p384),
            ("ecdsa_secp384r1_sha512_p1363_test", .p384),
            ("ecdsa_secp521r1_sha512_p1363_test", .p521),
        ]
        for (file, curve) in files {
            let vectors = try self.vectors(file, as: ECDSAVectors.self)
            var count = 0
            for group in vectors.testGroups {
                let point = try XCTUnwrap([UInt8](hex: group.publicKey.uncompressed))
                let key = try XCTUnwrap(ECDSAPublicKey(curve: curve, x963Representation: point[...]))
                let digestAlgorithm = try self.digestAlgorithm(group.sha)
                for test in group.tests {
                    count += 1
                    let message = try XCTUnwrap([UInt8](hex: test.msg))
                    let signature = try XCTUnwrap([UInt8](hex: test.sig))
                    let digest = digestAlgorithm.hash(message[...])
                    // This form has `r` and `s` at the width of a coordinate. Any other length is not valid.
                    let isValid =
                        signature.count == 2 * curve.coordinateByteCount
                        && key.isValidSignature(
                            r: signature.prefix(curve.coordinateByteCount),
                            s: signature.suffix(curve.coordinateByteCount),
                            digest: digest[...]
                        )
                    XCTAssertEqual(isValid, test.result == "valid", "\(file) \(test.tcId)")
                    XCTAssertTrue(["valid", "invalid"].contains(test.result))
                }
            }
            XCTAssertEqual(count, vectors.numberOfTests)
            XCTAssertGreaterThan(count, 200)
        }
    }

    func testECDSAMatchesSwiftCrypto() throws {
        var generator = SeededGenerator(state: 3)
        // Few rounds, because a build without optimization verifies slowly.
        for round in 0..<8 {
            let message = generator.bytes(round * 23)
            for curve in [EllipticCurve.p256, .p384, .p521] {
                let count = curve.coordinateByteCount
                let point: [UInt8]
                let signature: [UInt8]
                let verify: ([UInt8], [UInt8], DigestAlgorithm) -> Bool
                switch curve {
                case .p256:
                    let key = P256.Signing.PrivateKey()
                    point = Array(key.publicKey.x963Representation)
                    signature = try Array(key.signature(for: Crypto.SHA256.hash(data: message)).rawRepresentation)
                    verify = { signature, message, digestAlgorithm in
                        guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
                            return false
                        }
                        switch digestAlgorithm {
                        case .sha384:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA384.hash(data: message))
                        case .sha512:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA512.hash(data: message))
                        default:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA256.hash(data: message))
                        }
                    }
                case .p384:
                    let key = P384.Signing.PrivateKey()
                    point = Array(key.publicKey.x963Representation)
                    signature = try Array(key.signature(for: Crypto.SHA256.hash(data: message)).rawRepresentation)
                    verify = { signature, message, digestAlgorithm in
                        guard let signature = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else {
                            return false
                        }
                        switch digestAlgorithm {
                        case .sha384:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA384.hash(data: message))
                        case .sha512:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA512.hash(data: message))
                        default:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA256.hash(data: message))
                        }
                    }
                case .p521:
                    let key = P521.Signing.PrivateKey()
                    point = Array(key.publicKey.x963Representation)
                    signature = try Array(key.signature(for: Crypto.SHA256.hash(data: message)).rawRepresentation)
                    verify = { signature, message, digestAlgorithm in
                        guard let signature = try? P521.Signing.ECDSASignature(rawRepresentation: signature) else {
                            return false
                        }
                        switch digestAlgorithm {
                        case .sha384:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA384.hash(data: message))
                        case .sha512:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA512.hash(data: message))
                        default:
                            return key.publicKey.isValidSignature(signature, for: Crypto.SHA256.hash(data: message))
                        }
                    }
                }
                let ours = try XCTUnwrap(ECDSAPublicKey(curve: curve, x963Representation: point[...]))
                func check(_ signature: [UInt8], _ message: [UInt8], expected: Bool? = nil) {
                    for digestAlgorithm in [DigestAlgorithm.sha256, .sha384, .sha512] {
                        let isValid =
                            signature.count == 2 * count
                            && ours.isValidSignature(
                                r: signature.prefix(count),
                                s: signature.suffix(count),
                                digest: digestAlgorithm.hash(message[...])[...]
                            )
                        XCTAssertEqual(isValid, verify(signature, message, digestAlgorithm))
                        if let expected {
                            XCTAssertEqual(isValid, expected && digestAlgorithm == .sha256)
                        }
                    }
                }

                check(signature, message, expected: true)
                check(signature, message + [0], expected: false)
                for _ in 0..<4 {
                    var changed = signature
                    changed[Int.random(in: changed.indices, using: &generator)] ^=
                        1 << UInt8.random(in: 0..<8, using: &generator)
                    check(changed, message, expected: false)
                }
                check(generator.bytes(2 * count), message)
                check([UInt8](repeating: 0, count: 2 * count), message, expected: false)
                check(signature.prefix(count) + [UInt8](repeating: 0, count: count), message, expected: false)
                check([UInt8](repeating: 0, count: count) + signature.suffix(count), message, expected: false)
            }
        }
    }

    func testECDSASignatureNumbersMayHaveLeadingZerosButMustFit() throws {
        let key = P256.Signing.PrivateKey()
        let message = Array("message".utf8)
        let digest = DigestAlgorithm.sha256.hash(message[...])
        let signature = try Array(key.signature(for: Crypto.SHA256.hash(data: message)).rawRepresentation)
        let ours = try XCTUnwrap(
            ECDSAPublicKey(curve: .p256, x963Representation: Array(key.publicKey.x963Representation)[...])
        )
        let r = Array(signature.prefix(32))
        let s = Array(signature.suffix(32))
        XCTAssertTrue(ours.isValidSignature(r: r[...], s: s[...], digest: digest[...]))
        XCTAssertTrue(ours.isValidSignature(r: ([0, 0] + r)[...], s: ([0] + s)[...], digest: digest[...]))
        XCTAssertFalse(ours.isValidSignature(r: ([1] + r)[...], s: s[...], digest: digest[...]))
        XCTAssertFalse(ours.isValidSignature(r: r[...], s: ([1] + s)[...], digest: digest[...]))
        XCTAssertFalse(ours.isValidSignature(r: [], s: s[...], digest: digest[...]))
        XCTAssertFalse(ours.isValidSignature(r: r[...], s: [], digest: digest[...]))
        XCTAssertFalse(ours.isValidSignature(r: r[...], s: s[...], digest: []))
        XCTAssertFalse(ours.isValidSignature(r: s[...], s: r[...], digest: digest[...]))
    }

    // MARK: RSA

    private struct RSAVectors: Decodable {
        struct Group: Decodable {
            struct Test: Decodable {
                var tcId: Int
                var msg: String
                var sig: String
                var result: String
                var flags: [String]
            }
            var e: String
            var n: String
            var keyDer: String
            var sha: String
            var tests: [Test]
        }
        var numberOfTests: Int
        var testGroups: [Group]
    }

    func testRSAVectorsOfWycheproof() throws {
        let files = [
            "rsa_signature_2048_sha256_test", "rsa_signature_2048_sha512_test", "rsa_signature_3072_sha256_test",
            "rsa_signature_4096_sha512_test",
        ]
        for file in files {
            let vectors = try self.vectors(file, as: RSAVectors.self)
            var count = 0
            for group in vectors.testGroups {
                let modulus = try XCTUnwrap([UInt8](hex: group.n))
                let exponent = try XCTUnwrap([UInt8](hex: group.e))
                let key = try XCTUnwrap(RSAPublicKey(modulus: modulus[...], publicExponent: exponent[...]))
                let theirs = try _RSA.Signing.PublicKey(derRepresentation: XCTUnwrap([UInt8](hex: group.keyDer)))
                XCTAssertEqual(key.keySizeInBits, theirs.keySizeInBits)
                let digestAlgorithm = try self.digestAlgorithm(group.sha)
                for test in group.tests {
                    count += 1
                    let message = try XCTUnwrap([UInt8](hex: test.msg))
                    let signature = try XCTUnwrap([UInt8](hex: test.sig))
                    let isValid = key.isValidPKCS1v15Signature(
                        signature[...],
                        digest: digestAlgorithm.hash(message[...])[...],
                        digestAlgorithm: digestAlgorithm
                    )
                    let theirSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)
                    let expected: Bool
                    switch digestAlgorithm {
                    case .sha512:
                        expected = theirs.isValidSignature(
                            theirSignature,
                            for: Crypto.SHA512.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    default:
                        expected = theirs.isValidSignature(
                            theirSignature,
                            for: Crypto.SHA256.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    }
                    XCTAssertEqual(isValid, expected, "\(file) \(test.tcId)")
                    switch test.result {
                    case "valid": XCTAssertTrue(isValid, "\(file) \(test.tcId)")
                    case "invalid": XCTAssertFalse(isValid, "\(file) \(test.tcId)")
                    // Either a small public exponent, which is fine, or an encoding of the digest that
                    // some libraries accept for the sake of old signers. We do not.
                    case "acceptable": XCTAssertEqual(isValid, test.flags == ["SmallPublicKey"], "\(file) \(test.tcId)")
                    default: XCTFail(test.result)
                    }
                }
            }
            XCTAssertEqual(count, vectors.numberOfTests)
            XCTAssertGreaterThan(count, 200)
        }
    }

    func testRSAMatchesSwiftCrypto() throws {
        var generator = SeededGenerator(state: 4)
        for keySize in [_RSA.Signing.KeySize.bits2048, .bits3072] {
            let key = try _RSA.Signing.PrivateKey(keySize: keySize)
            let primitives = try key.publicKey.getKeyPrimitives()
            let ours = try XCTUnwrap(
                RSAPublicKey(
                    modulus: Array(primitives.modulus)[...],
                    publicExponent: Array(primitives.publicExponent)[...]
                )
            )
            XCTAssertEqual(ours.keySizeInBits, key.publicKey.keySizeInBits)
            let message = generator.bytes(100)

            func check(_ signature: [UInt8], _ message: [UInt8], expected: Bool? = nil) {
                let theirSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)
                let pairs: [(DigestAlgorithm, Bool)] = [
                    (
                        .insecureSHA1,
                        key.publicKey.isValidSignature(
                            theirSignature,
                            for: Insecure.SHA1.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    ),
                    (
                        .sha256,
                        key.publicKey.isValidSignature(
                            theirSignature,
                            for: Crypto.SHA256.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    ),
                    (
                        .sha384,
                        key.publicKey.isValidSignature(
                            theirSignature,
                            for: Crypto.SHA384.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    ),
                    (
                        .sha512,
                        key.publicKey.isValidSignature(
                            theirSignature,
                            for: Crypto.SHA512.hash(data: message),
                            padding: .insecurePKCS1v1_5
                        )
                    ),
                ]
                for (digestAlgorithm, theirs) in pairs {
                    let isValid = ours.isValidPKCS1v15Signature(
                        signature[...],
                        digest: digestAlgorithm.hash(message[...])[...],
                        digestAlgorithm: digestAlgorithm
                    )
                    XCTAssertEqual(isValid, theirs)
                    if let expected, !expected {
                        XCTAssertFalse(isValid)
                    }
                }
            }

            let signatures = try [
                Array(
                    key.signature(for: Insecure.SHA1.hash(data: message), padding: .insecurePKCS1v1_5).rawRepresentation
                ),
                Array(
                    key.signature(for: Crypto.SHA256.hash(data: message), padding: .insecurePKCS1v1_5).rawRepresentation
                ),
                Array(
                    key.signature(for: Crypto.SHA384.hash(data: message), padding: .insecurePKCS1v1_5).rawRepresentation
                ),
                Array(
                    key.signature(for: Crypto.SHA512.hash(data: message), padding: .insecurePKCS1v1_5).rawRepresentation
                ),
                // The other padding must not verify.
                Array(key.signature(for: Crypto.SHA256.hash(data: message), padding: .PSS).rawRepresentation),
            ]
            for (index, signature) in signatures.enumerated() {
                check(signature, message)
                if index < 4 {
                    let digestAlgorithm = [DigestAlgorithm.insecureSHA1, .sha256, .sha384, .sha512][index]
                    XCTAssertTrue(
                        ours.isValidPKCS1v15Signature(
                            signature[...],
                            digest: digestAlgorithm.hash(message[...])[...],
                            digestAlgorithm: digestAlgorithm
                        )
                    )
                }
                check(signature, message + [0], expected: false)
                check([0] + signature, message, expected: false)
                check(Array(signature.dropFirst()), message, expected: false)
                for _ in 0..<4 {
                    var changed = signature
                    changed[Int.random(in: changed.indices, using: &generator)] ^=
                        1 << UInt8.random(in: 0..<8, using: &generator)
                    check(changed, message, expected: false)
                }
            }
            check(generator.bytes(signatures[0].count), message, expected: false)
            check([UInt8](repeating: 0, count: signatures[0].count), message, expected: false)
            check([UInt8](repeating: 0xff, count: signatures[0].count), message, expected: false)
            // The modulus itself is zero modulo the modulus, and is not below it.
            check(Array(primitives.modulus), message, expected: false)
        }
    }

    func testRSAKeysOutsideTheLimitsAreRejected() throws {
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let primitives = try key.publicKey.getKeyPrimitives()
        let modulus = Array(primitives.modulus)
        let exponent = Array(primitives.publicExponent)
        XCTAssertNotNil(RSAPublicKey(modulus: modulus[...], publicExponent: exponent[...]))
        XCTAssertNotNil(RSAPublicKey(modulus: ([0, 0] + modulus)[...], publicExponent: ([0] + exponent)[...]))
        XCTAssertNotNil(RSAPublicKey(modulus: modulus[...], publicExponent: [3]))
        XCTAssertNotNil(RSAPublicKey(modulus: modulus[...], publicExponent: [1, 0xff, 0xff, 0xff, 0xff]))

        XCTAssertNil(RSAPublicKey(modulus: [], publicExponent: exponent[...]))
        XCTAssertNil(RSAPublicKey(modulus: [0], publicExponent: exponent[...]))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: []))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: [0]))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: [1]))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: [2]))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: [1, 0, 0]))
        XCTAssertNil(RSAPublicKey(modulus: modulus[...], publicExponent: [3, 0xff, 0xff, 0xff, 0xff]))
        // An even modulus, one bit too few, and one bit too many.
        XCTAssertNil(
            RSAPublicKey(modulus: (modulus.dropLast() + [modulus.last! & 0xfe])[...], publicExponent: exponent[...])
        )
        XCTAssertNil(RSAPublicKey(modulus: ([0x7f] + modulus.dropFirst())[...], publicExponent: exponent[...]))
        let wide = [UInt8](repeating: 0xff, count: 1024)
        XCTAssertNotNil(RSAPublicKey(modulus: wide[...], publicExponent: exponent[...]))
        XCTAssertNil(RSAPublicKey(modulus: ([1] + wide)[...], publicExponent: exponent[...]))
    }

    // MARK: Arithmetic

    func testModularArithmeticMatchesArithmeticOnSmallNumbers() throws {
        var generator = SeededGenerator(state: 5)
        for _ in 0..<2000 {
            // Two limbs, so that 128-bit arithmetic of the standard library can check the results.
            let modulusValue = UInt64.random(in: (1 << 32)...UInt64.max, using: &generator) | 1
            let modulus = try XCTUnwrap(Modulus(limbs(modulusValue)))
            let a = UInt64.random(in: 0..<modulusValue, using: &generator)
            let b = UInt64.random(in: 0..<modulusValue, using: &generator)

            XCTAssertEqual(modulus.number(modulus.residue(limbs(a))), limbs(a))
            let product = a.multipliedFullWidth(by: b)
            XCTAssertEqual(
                modulus.number(modulus.multiply(modulus.residue(limbs(a)), modulus.residue(limbs(b)))),
                limbs(modulusValue.dividingFullWidth(product).remainder)
            )
            let (sum, overflow) = a.addingReportingOverflow(b)
            XCTAssertEqual(
                modulus.add(limbs(a), limbs(b)),
                limbs(overflow || sum >= modulusValue ? sum &- modulusValue : sum)
            )
            XCTAssertEqual(modulus.subtract(limbs(a), limbs(b)), limbs(a >= b ? a - b : a &- b &+ modulusValue))
            XCTAssertEqual(modulus.reduceOnce(limbs(a)), limbs(a))
        }

        func limbs(_ value: UInt64) -> [UInt32] {
            [UInt32(truncatingIfNeeded: value), UInt32(truncatingIfNeeded: value >> 32)]
        }
    }

    func testModuliThatAreNotOddOrTooSmallAreRejected() {
        XCTAssertNil(Modulus([]))
        XCTAssertNil(Modulus([0]))
        XCTAssertNil(Modulus([1]))
        XCTAssertNil(Modulus([2]))
        XCTAssertNil(Modulus([4, 1]))
        XCTAssertNil(Modulus([3, 0]))
        XCTAssertNotNil(Modulus([3]))
        XCTAssertNotNil(Modulus([1, 1]))
    }

    func testInverseModuloAPrimeWithALowLimbOfOne() throws {
        // 2^32 + 15 is prime... its low limb is 15; 2^64 - 2^32 + 1 is prime, with a low limb of one.
        let modulus = try XCTUnwrap(Modulus([1, 0xffff_ffff]))
        let value = modulus.residue([12345, 678])
        XCTAssertEqual(modulus.multiply(value, modulus.inverse(value)), modulus.one)
    }
}
