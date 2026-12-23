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
/// A NIST curve over a prime field, `y^2 = x^3 - 3x + b`.
public enum EllipticCurve: Sendable, Hashable {
    case p256
    case p384
    case p521

    /// The number of bytes in a coordinate and in a scalar.
    public var coordinateByteCount: Int {
        switch self {
        case .p256: 32
        case .p384: 48
        case .p521: 66
        }
    }

    var parameters: (p: String, b: String, x: String, y: String, n: String) {
        switch self {
        case .p256:
            (
                p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                x: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                y: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
            )
        case .p384:
            (
                p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                    + "ffffffff0000000000000000ffffffff",
                b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
                    + "c656398d8a2ed19d2a85c8edd3ec2aef",
                x: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
                    + "5502f25dbf55296c3a545e3872760ab7",
                y: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
                    + "0a60b1ce1d7e819d7a431d7c90ea0e5f",
                n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                    + "581a0db248b0a77aecec196accc52973"
            )
        case .p521:
            (
                p: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                b: "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109"
                    + "e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                x: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d"
                    + "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                y: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e66"
                    + "2c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                n: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    + "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
            )
        }
    }
}

/// A curve with its numbers ready for arithmetic. Field elements are residues of `field`.
struct CurveArithmetic {
    /// The prime of the field of the coordinates.
    let field: Modulus

    /// The prime order of the group.
    let order: Modulus

    let b: [UInt32]
    let generator: Point

    /// A point in Jacobian coordinates: the affine point is `(x / z^2, y / z^3)`, and the point
    /// at infinity has a `z` of zero.
    struct Point {
        var x: [UInt32]
        var y: [UInt32]
        var z: [UInt32]
    }

    init(_ curve: EllipticCurve) {
        let parameters = curve.parameters
        let limbCount = (curve.coordinateByteCount + 3) / 4
        func number(_ hex: String) -> [UInt32] {
            // These cannot fail: the constants above are hexadecimal and as long as a coordinate.
            Modulus.number(bigEndian: [UInt8](hex: hex)![...], limbCount: limbCount)!
        }
        // Nor can these: the constants are odd primes.
        let field = Modulus(number(parameters.p))!
        self.field = field
        self.order = Modulus(number(parameters.n))!
        self.b = field.residue(number(parameters.b))
        self.generator = Point(
            x: field.residue(number(parameters.x)),
            y: field.residue(number(parameters.y)),
            z: field.one
        )
    }

    var infinity: Point {
        let zero = [UInt32](repeating: 0, count: self.field.limbCount)
        return Point(x: self.field.one, y: self.field.one, z: zero)
    }

    func isInfinity(_ point: Point) -> Bool {
        Modulus.isZero(point.z)
    }

    /// The point with these affine coordinates, or `nil` if they are not below the prime or the
    /// point is not on the curve. The order of the group is prime, so every point on the curve
    /// other than infinity generates it.
    func point(x: ArraySlice<UInt8>, y: ArraySlice<UInt8>) -> Point? {
        let field = self.field
        guard
            let x = field.number(bigEndian: x), field.contains(x),
            let y = field.number(bigEndian: y), field.contains(y)
        else {
            return nil
        }
        let point = Point(x: field.residue(x), y: field.residue(y), z: field.one)

        // y^2 = x^3 - 3x + b
        let threeX = field.add(field.add(point.x, point.x), point.x)
        let cube = field.multiply(field.square(point.x), point.x)
        let right = field.add(field.subtract(cube, threeX), self.b)
        guard field.square(point.y) == right else {
            return nil
        }
        return point
    }

    func double(_ point: Point) -> Point {
        // "dbl-2001-b" of the Explicit-Formulas Database. A point at infinity stays there,
        // because the new z is a multiple of the old one.
        let field = self.field
        let delta = field.square(point.z)
        let gamma = field.square(point.y)
        let beta = field.multiply(point.x, gamma)
        let product = field.multiply(field.subtract(point.x, delta), field.add(point.x, delta))
        let alpha = field.add(field.add(product, product), product)
        let twoBeta = field.add(beta, beta)
        let fourBeta = field.add(twoBeta, twoBeta)
        let x = field.subtract(field.square(alpha), field.add(fourBeta, fourBeta))
        let sum = field.add(point.y, point.z)
        let z = field.subtract(field.subtract(field.square(sum), gamma), delta)
        let gammaSquared = field.square(gamma)
        let twoGammaSquared = field.add(gammaSquared, gammaSquared)
        let fourGammaSquared = field.add(twoGammaSquared, twoGammaSquared)
        let y = field.subtract(
            field.multiply(alpha, field.subtract(fourBeta, x)),
            field.add(fourGammaSquared, fourGammaSquared)
        )
        return Point(x: x, y: y, z: z)
    }

    func add(_ lhs: Point, _ rhs: Point) -> Point {
        if self.isInfinity(lhs) { return rhs }
        if self.isInfinity(rhs) { return lhs }
        let field = self.field
        let lhsZSquared = field.square(lhs.z)
        let rhsZSquared = field.square(rhs.z)
        let u1 = field.multiply(lhs.x, rhsZSquared)
        let u2 = field.multiply(rhs.x, lhsZSquared)
        let s1 = field.multiply(lhs.y, field.multiply(rhsZSquared, rhs.z))
        let s2 = field.multiply(rhs.y, field.multiply(lhsZSquared, lhs.z))
        if u1 == u2 {
            // The same x: the points are equal or opposite.
            return s1 == s2 ? self.double(lhs) : self.infinity
        }
        let h = field.subtract(u2, u1)
        let r = field.subtract(s2, s1)
        let hSquared = field.square(h)
        let hCubed = field.multiply(hSquared, h)
        let v = field.multiply(u1, hSquared)
        let x = field.subtract(field.subtract(field.square(r), hCubed), field.add(v, v))
        let y = field.subtract(
            field.multiply(r, field.subtract(v, x)),
            field.multiply(s1, hCubed)
        )
        let z = field.multiply(field.multiply(lhs.z, rhs.z), h)
        return Point(x: x, y: y, z: z)
    }

    /// `first * generator + second * point`, for numbers as wide as the order.
    func combination(_ first: [UInt32], _ second: [UInt32], _ point: Point) -> Point {
        let both = self.add(self.generator, point)
        var result = self.infinity
        for limb in first.indices.reversed() {
            for bit in (0..<UInt32(32)).reversed() {
                result = self.double(result)
                switch (first[limb] >> bit & 1, second[limb] >> bit & 1) {
                case (1, 1): result = self.add(result, both)
                case (1, _): result = self.add(result, self.generator)
                case (_, 1): result = self.add(result, point)
                default: break
                }
            }
        }
        return result
    }

    /// The affine x coordinate as a number, for a point that is not at infinity.
    func affineX(_ point: Point) -> [UInt32] {
        let field = self.field
        let inverse = field.inverse(point.z)
        return field.number(field.multiply(point.x, field.square(inverse)))
    }
}

extension [UInt8] {
    /// The bytes that a hexadecimal string spells, or `nil` for other strings.
    init?(hex: String) {
        var bytes = [UInt8]()
        var high: UInt8?
        for character in hex.utf8 {
            let digit: UInt8
            switch character {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = character - UInt8(ascii: "0")
            case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = character - UInt8(ascii: "a") + 10
            default: return nil
            }
            if let first = high {
                bytes.append(first << 4 | digit)
                high = nil
            } else {
                high = digit
            }
        }
        guard high == nil else { return nil }
        self = bytes
    }
}
