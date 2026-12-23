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

/// A fixed seed keeps failures reproducible.
struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64 = 20_261_223

    mutating func next() -> UInt64 {
        self.state &+= 0x9e37_79b9_7f4a_7c15
        var z = self.state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }
}

/// Flips, replaces, removes or inserts bytes at a random place, or cuts the rest off.
func mutated(_ bytes: [UInt8], using generator: inout SeededGenerator) -> [UInt8] {
    var bytes = bytes
    let index = Int.random(in: bytes.indices, using: &generator)
    switch Int.random(in: 0..<6, using: &generator) {
    case 0:
        bytes[index] ^= 1 << UInt8.random(in: 0..<8, using: &generator)
    case 1:
        let old = bytes[index]
        let extremes: [UInt8] = [0x00, 0x7f, 0x80, 0xff, 0x30, 0x84]
        bytes[index] = extremes[Int.random(in: extremes.indices, using: &generator)]
        if bytes[index] == old { bytes[index] = ~old }
    case 2:
        bytes.removeSubrange(index...)
    case 3:
        bytes.remove(at: index)
    case 4:
        bytes.insert(.random(in: .min ... .max, using: &generator), at: index)
    default:
        let end = min(bytes.count, index + 8)
        let old = bytes[index..<end]
        for index in index..<end {
            bytes[index] = .random(in: .min ... .max, using: &generator)
        }
        if bytes[index..<end] == old { bytes[index] = ~bytes[index] }
    }
    return bytes
}

/// Sequences in sequences, each with the right length, so only a limit on the depth stops a parser.
func nestedSequences(depth: Int) -> [UInt8] {
    var bytes: [UInt8] = []
    for _ in 0..<depth {
        var header: [UInt8] = [0x30]
        if bytes.count < 0x80 {
            header.append(UInt8(bytes.count))
        } else {
            var length: [UInt8] = []
            var count = bytes.count
            while count > 0 {
                length.insert(UInt8(count & 0xff), at: 0)
                count >>= 8
            }
            header.append(0x80 | UInt8(length.count))
            header += length
        }
        bytes = header + bytes
    }
    return bytes
}
