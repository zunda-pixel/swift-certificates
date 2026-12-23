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

// This module verifies signatures without swift-crypto, for platforms where swift-crypto does
// not build. It only handles public data, so none of it is written to run in constant time.
// It must never be given a private key.

/// An odd modulus, with what Montgomery multiplication by it needs.
///
/// Numbers are little-endian arrays of 32-bit limbs, as long as the modulus. A residue is a
/// number below the modulus in Montgomery form: `a` is stored as `a * R`, where `R` is
/// `2^(32 * limbCount)`.
struct Modulus {
    let limbs: [UInt32]

    /// `-1 / limbs[0]` modulo `2^32`.
    private let negatedInverse: UInt32

    /// `R * R` modulo the modulus.
    private let rSquared: [UInt32]

    /// The residue of one, `R` modulo the modulus.
    let one: [UInt32]

    var limbCount: Int { self.limbs.count }

    /// - Parameter limbs: An odd number of at least three, with a top limb that is not zero.
    init?(_ limbs: [UInt32]) {
        guard let top = limbs.last, top != 0, limbs[0] & 1 == 1, limbs.count > 1 || limbs[0] >= 3 else {
            return nil
        }
        self.limbs = limbs

        // Newton's iteration doubles the number of correct low bits. An odd number is its own
        // inverse modulo 8, so five rounds give 96 bits.
        var inverse = limbs[0]
        for _ in 0..<5 {
            inverse = inverse &* (2 &- limbs[0] &* inverse)
        }
        self.negatedInverse = 0 &- inverse

        var power = [UInt32](repeating: 0, count: limbs.count)
        power[0] = 1
        for _ in 0..<(32 * limbs.count) {
            Modulus.double(&power, modulo: limbs)
        }
        self.one = power
        for _ in 0..<(32 * limbs.count) {
            Modulus.double(&power, modulo: limbs)
        }
        self.rSquared = power
    }

    /// The number as limbs of this width, or `nil` if it does not fit. Leading zero bytes are fine.
    func number(bigEndian bytes: ArraySlice<UInt8>) -> [UInt32]? {
        Modulus.number(bigEndian: bytes, limbCount: self.limbCount)
    }

    static func number(bigEndian bytes: ArraySlice<UInt8>, limbCount: Int) -> [UInt32]? {
        var limbs = [UInt32](repeating: 0, count: limbCount)
        var position = 0
        for byte in bytes.reversed() {
            let limb = position / 4
            if limb < limbCount {
                limbs[limb] |= UInt32(byte) << UInt32(8 * (position % 4))
            } else if byte != 0 {
                return nil
            }
            position += 1
        }
        return limbs
    }

    /// The limbs of a number without leading zero limbs.
    static func trimmedNumber(bigEndian bytes: ArraySlice<UInt8>) -> [UInt32] {
        let significant = bytes.drop(while: { $0 == 0 })
        // This cannot fail: the limbs hold every byte.
        return Modulus.number(bigEndian: significant, limbCount: (significant.count + 3) / 4)!
    }

    static func isLess(_ lhs: [UInt32], than rhs: [UInt32]) -> Bool {
        precondition(lhs.count == rhs.count)
        for index in lhs.indices.reversed() where lhs[index] != rhs[index] {
            return lhs[index] < rhs[index]
        }
        return false
    }

    static func isZero(_ number: [UInt32]) -> Bool {
        number.allSatisfy { $0 == 0 }
    }

    /// Whether the number is below the modulus.
    func contains(_ number: [UInt32]) -> Bool {
        Modulus.isLess(number, than: self.limbs)
    }

    /// Subtracts and returns whether it borrowed.
    @discardableResult
    private static func subtract(_ rhs: [UInt32], from lhs: inout [UInt32]) -> Bool {
        var borrow: UInt32 = 0
        for index in rhs.indices {
            let (partial, first) = lhs[index].subtractingReportingOverflow(rhs[index])
            let (difference, second) = partial.subtractingReportingOverflow(borrow)
            lhs[index] = difference
            borrow = first || second ? 1 : 0
        }
        return borrow != 0
    }

    /// Doubles a number below the modulus, modulo the modulus.
    private static func double(_ number: inout [UInt32], modulo modulus: [UInt32]) {
        var carry: UInt32 = 0
        for index in number.indices {
            let next = number[index] >> 31
            number[index] = number[index] << 1 | carry
            carry = next
        }
        if carry != 0 || !Modulus.isLess(number, than: modulus) {
            Modulus.subtract(modulus, from: &number)
        }
    }

    /// A number that is below twice the modulus, modulo the modulus.
    func reduceOnce(_ number: [UInt32]) -> [UInt32] {
        var number = number
        if !self.contains(number) {
            Modulus.subtract(self.limbs, from: &number)
        }
        return number
    }

    func add(_ lhs: [UInt32], _ rhs: [UInt32]) -> [UInt32] {
        var sum = lhs
        var carry: UInt32 = 0
        for index in rhs.indices {
            let (partial, first) = sum[index].addingReportingOverflow(rhs[index])
            let (total, second) = partial.addingReportingOverflow(carry)
            sum[index] = total
            carry = first || second ? 1 : 0
        }
        if carry != 0 || !self.contains(sum) {
            Modulus.subtract(self.limbs, from: &sum)
        }
        return sum
    }

    func subtract(_ lhs: [UInt32], _ rhs: [UInt32]) -> [UInt32] {
        var difference = lhs
        if Modulus.subtract(rhs, from: &difference) {
            var carry: UInt32 = 0
            for index in difference.indices {
                let (partial, first) = difference[index].addingReportingOverflow(self.limbs[index])
                let (total, second) = partial.addingReportingOverflow(carry)
                difference[index] = total
                carry = first || second ? 1 : 0
            }
        }
        return difference
    }

    /// `lhs * rhs / R` modulo the modulus, for numbers below the modulus. This is the product of
    /// two residues.
    func multiply(_ lhs: [UInt32], _ rhs: [UInt32]) -> [UInt32] {
        let count = self.limbCount
        precondition(lhs.count == count && rhs.count == count)
        var result = [UInt32](repeating: 0, count: count + 2)
        for outer in 0..<count {
            var carry: UInt64 = 0
            for inner in 0..<count {
                let value = UInt64(result[inner]) + UInt64(lhs[inner]) * UInt64(rhs[outer]) + carry
                result[inner] = UInt32(truncatingIfNeeded: value)
                carry = value >> 32
            }
            var value = UInt64(result[count]) + carry
            result[count] = UInt32(truncatingIfNeeded: value)
            result[count + 1] = UInt32(truncatingIfNeeded: value >> 32)

            // Adding this multiple of the modulus clears the lowest limb, which is then dropped.
            let factor = UInt64(result[0] &* self.negatedInverse)
            carry = (UInt64(result[0]) + factor * UInt64(self.limbs[0])) >> 32
            for inner in 1..<count {
                let value = UInt64(result[inner]) + factor * UInt64(self.limbs[inner]) + carry
                result[inner - 1] = UInt32(truncatingIfNeeded: value)
                carry = value >> 32
            }
            value = UInt64(result[count]) + carry
            result[count - 1] = UInt32(truncatingIfNeeded: value)
            result[count] = result[count + 1] &+ UInt32(truncatingIfNeeded: value >> 32)
        }
        let overflowed = result[count] != 0
        result.removeLast(2)
        if overflowed || !self.contains(result) {
            Modulus.subtract(self.limbs, from: &result)
        }
        return result
    }

    func square(_ number: [UInt32]) -> [UInt32] {
        self.multiply(number, number)
    }

    /// The residue of a number below the modulus.
    func residue(_ number: [UInt32]) -> [UInt32] {
        self.multiply(number, self.rSquared)
    }

    /// The number that a residue stands for.
    func number(_ residue: [UInt32]) -> [UInt32] {
        var one = [UInt32](repeating: 0, count: self.limbCount)
        one[0] = 1
        return self.multiply(residue, one)
    }

    /// A residue raised to a power, which is a number of any width.
    func power(_ base: [UInt32], _ exponent: [UInt32]) -> [UInt32] {
        var result = self.one
        for limb in exponent.reversed() {
            for bit in (0..<32).reversed() {
                result = self.square(result)
                if limb >> UInt32(bit) & 1 == 1 {
                    result = self.multiply(result, base)
                }
            }
        }
        return result
    }

    /// The inverse of a residue that is not zero. The modulus must be prime.
    func inverse(_ residue: [UInt32]) -> [UInt32] {
        // Fermat: the inverse is the power of the modulus minus two. The modulus is at least
        // three, so this does not borrow.
        var exponent = self.limbs
        var two = [UInt32](repeating: 0, count: self.limbCount)
        two[0] = 2
        Modulus.subtract(two, from: &exponent)
        return self.power(residue, exponent)
    }
}
