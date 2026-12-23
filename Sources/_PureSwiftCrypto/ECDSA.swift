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
/// A public key that verifies ECDSA signatures.
public struct ECDSAPublicKey: Sendable, Hashable {
    public let curve: EllipticCurve

    /// The uncompressed point: 4, then the two coordinates.
    public let x963Representation: [UInt8]

    /// - Parameter x963Representation: An uncompressed point. Compressed points, the point at
    ///   infinity and points that are not on the curve are rejected.
    public init?(curve: EllipticCurve, x963Representation: ArraySlice<UInt8>) {
        let count = curve.coordinateByteCount
        guard x963Representation.count == 1 + 2 * count, x963Representation.first == 4 else {
            return nil
        }
        let coordinates = x963Representation.dropFirst()
        guard CurveArithmetic(curve).point(x: coordinates.prefix(count), y: coordinates.suffix(count)) != nil
        else {
            return nil
        }
        self.curve = curve
        self.x963Representation = Array(x963Representation)
    }

    /// Whether `r` and `s` sign `digest` with the private key of this public key.
    ///
    /// - Parameters:
    ///   - r: A big-endian number. Leading zero bytes are fine.
    ///   - s: A big-endian number. Leading zero bytes are fine.
    ///   - digest: The hash of the message. Only as many leading bits as the order of the curve
    ///     has are used.
    public func isValidSignature(r: ArraySlice<UInt8>, s: ArraySlice<UInt8>, digest: ArraySlice<UInt8>) -> Bool {
        let arithmetic = CurveArithmetic(self.curve)
        let order = arithmetic.order
        let count = self.curve.coordinateByteCount
        let coordinates = self.x963Representation.dropFirst()
        guard
            let key = arithmetic.point(x: coordinates.prefix(count), y: coordinates.suffix(count)),
            let r = order.number(bigEndian: r), order.contains(r), !Modulus.isZero(r),
            let s = order.number(bigEndian: s), order.contains(s), !Modulus.isZero(s),
            !digest.isEmpty
        else {
            return false
        }

        // Cutting off bytes is all it takes to keep the leading bits, because the orders of P-256
        // and P-384 have a whole number of bytes. That of P-521 does not, so longer digests are
        // refused for it; no hash function in use makes one. The result has no more bits than
        // the order, which makes it less than twice the order.
        guard
            self.curve != .p521 || digest.count < count,
            let leading = order.number(bigEndian: digest.prefix(count))
        else {
            return false
        }
        let hash = order.reduceOnce(leading)

        let inverse = order.inverse(order.residue(s))
        let first = order.number(order.multiply(order.residue(hash), inverse))
        let second = order.number(order.multiply(order.residue(r), inverse))
        let point = arithmetic.combination(first, second, key)
        guard !arithmetic.isInfinity(point) else {
            return false
        }

        // The primes of these fields are below twice the order of their groups.
        return order.reduceOnce(arithmetic.affineX(point)) == r
    }
}
