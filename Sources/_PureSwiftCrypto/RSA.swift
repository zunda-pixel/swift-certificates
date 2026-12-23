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
/// A public key that verifies RSA signatures with the padding of PKCS #1 version 1.5.
public struct RSAPublicKey: Sendable, Hashable {
    /// The modulus as a big-endian number without leading zero bytes.
    public let modulus: [UInt8]

    /// The public exponent as a big-endian number without leading zero bytes.
    public let publicExponent: [UInt8]

    public var keySizeInBits: Int {
        // The initializer refuses an empty modulus.
        self.modulus.count * 8 - self.modulus[0].leadingZeroBitCount
    }

    /// The limits are those of BoringSSL, which backs swift-crypto on most platforms, and the
    /// lower limit on the modulus is that of swift-crypto.
    ///
    /// - Parameters:
    ///   - modulus: A big-endian odd number of 2048 to 8192 bits.
    ///   - publicExponent: A big-endian odd number of at least 3 and at most 33 bits.
    public init?(modulus: ArraySlice<UInt8>, publicExponent: ArraySlice<UInt8>) {
        let modulus = Array(modulus.drop(while: { $0 == 0 }))
        let publicExponent = Array(publicExponent.drop(while: { $0 == 0 }))
        guard let lowModulus = modulus.last, lowModulus & 1 == 1, let lowExponent = publicExponent.last,
            lowExponent & 1 == 1
        else {
            return nil
        }
        let exponentBitCount = publicExponent.count * 8 - publicExponent[0].leadingZeroBitCount
        guard exponentBitCount >= 2, exponentBitCount <= 33 else {
            return nil
        }
        self.modulus = modulus
        self.publicExponent = publicExponent
        guard (2048...8192).contains(self.keySizeInBits) else {
            return nil
        }
    }

    /// Whether `signature` signs `digest`, which `digestAlgorithm` made, with the private key of
    /// this public key.
    public func isValidPKCS1v15Signature(
        _ signature: ArraySlice<UInt8>,
        digest: ArraySlice<UInt8>,
        digestAlgorithm: DigestAlgorithm
    ) -> Bool {
        guard
            signature.count == self.modulus.count,
            digest.count == digestAlgorithm.digestByteCount,
            let modulus = Modulus(Modulus.trimmedNumber(bigEndian: self.modulus[...])),
            let number = modulus.number(bigEndian: signature), modulus.contains(number)
        else {
            return false
        }
        let exponent = Modulus.trimmedNumber(bigEndian: self.publicExponent[...])
        let message = modulus.number(modulus.power(modulus.residue(number), exponent))

        // The encoding has one form, so building it and comparing is enough, and leaves no
        // room for the forgeries that lenient parsers of the padding have allowed.
        let prefix: [UInt8]
        switch digestAlgorithm {
        case .insecureSHA1:
            prefix = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14]
        case .sha256:
            prefix = [
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
                0x00, 0x04, 0x20,
            ]
        case .sha384:
            prefix = [
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
                0x00, 0x04, 0x30,
            ]
        case .sha512:
            prefix = [
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
                0x00, 0x04, 0x40,
            ]
        }
        // A modulus of 2048 bits leaves far more than the eight bytes of padding required.
        let paddingByteCount = self.modulus.count - 3 - prefix.count - digest.count
        var expected: [UInt8] = [0x00, 0x01]
        expected.append(contentsOf: repeatElement(0xff, count: paddingByteCount))
        expected.append(0x00)
        expected.append(contentsOf: prefix)
        expected.append(contentsOf: digest)

        guard let expectedNumber = modulus.number(bigEndian: expected[...]) else {
            return false
        }
        return message == expectedNumber
    }
}
