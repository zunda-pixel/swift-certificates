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
/// A hash function that certificates use.
public enum DigestAlgorithm: Sendable, Hashable {
    /// Broken for signatures, but certificates still name keys by this hash.
    case insecureSHA1
    case sha256
    case sha384
    case sha512

    public var digestByteCount: Int {
        switch self {
        case .insecureSHA1: 20
        case .sha256: 32
        case .sha384: 48
        case .sha512: 64
        }
    }

    public func hash(_ message: ArraySlice<UInt8>) -> [UInt8] {
        switch self {
        case .insecureSHA1:
            return SHA1.hash(message)
        case .sha256:
            return SHA256.hash(message)
        case .sha384:
            return Array(SHA512.hash(message, initial: SHA512.initialSHA384).prefix(48))
        case .sha512:
            return SHA512.hash(message, initial: SHA512.initialSHA512)
        }
    }
}

/// Calls `body` with each block of the padded message: the message, a one bit, zero bits, and
/// the number of bits of the message as a big-endian number in `lengthByteCount` bytes.
private func forEachPaddedBlock(
    of message: ArraySlice<UInt8>,
    blockByteCount: Int,
    lengthByteCount: Int,
    _ body: (ArraySlice<UInt8>) -> Void
) {
    var rest = message
    while rest.count >= blockByteCount {
        body(rest.prefix(blockByteCount))
        rest = rest.dropFirst(blockByteCount)
    }
    var tail = Array(rest)
    tail.append(0x80)
    while tail.count % blockByteCount != blockByteCount - lengthByteCount {
        tail.append(0)
    }
    // An array holds fewer than 2^61 bytes, so the number of bits fits in 64 bits.
    let bitCount = UInt64(message.count) * 8
    tail.append(contentsOf: repeatElement(0, count: lengthByteCount - 8))
    for shift in stride(from: 56, through: 0, by: -8) {
        tail.append(UInt8(truncatingIfNeeded: bitCount >> UInt64(shift)))
    }
    var blocks = tail[...]
    while !blocks.isEmpty {
        body(blocks.prefix(blockByteCount))
        blocks = blocks.dropFirst(blockByteCount)
    }
}

private func bigEndianWords32(_ block: ArraySlice<UInt8>, into words: inout [UInt32]) {
    var index = block.startIndex
    for word in 0..<16 {
        words[word] =
            UInt32(block[index]) << 24 | UInt32(block[index + 1]) << 16 | UInt32(block[index + 2]) << 8
            | UInt32(block[index + 3])
        index += 4
    }
}

private func bigEndianBytes<Word: FixedWidthInteger>(_ words: [Word]) -> [UInt8] {
    var bytes = [UInt8]()
    bytes.reserveCapacity(words.count * Word.bitWidth / 8)
    for word in words {
        for shift in stride(from: Word.bitWidth - 8, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: word >> Word(shift)))
        }
    }
    return bytes
}

enum SHA1 {
    static func hash(_ message: ArraySlice<UInt8>) -> [UInt8] {
        var state: [UInt32] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0]
        var words = [UInt32](repeating: 0, count: 80)
        forEachPaddedBlock(of: message, blockByteCount: 64, lengthByteCount: 8) { block in
            bigEndianWords32(block, into: &words)
            for index in 16..<80 {
                let mixed = words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]
                words[index] = mixed << 1 | mixed >> 31
            }
            var (a, b, c, d, e) = (state[0], state[1], state[2], state[3], state[4])
            for index in 0..<80 {
                let function: UInt32
                let constant: UInt32
                switch index {
                case 0..<20:
                    function = (b & c) | (~b & d)
                    constant = 0x5a82_7999
                case 20..<40:
                    function = b ^ c ^ d
                    constant = 0x6ed9_eba1
                case 40..<60:
                    function = (b & c) | (b & d) | (c & d)
                    constant = 0x8f1b_bcdc
                default:
                    function = b ^ c ^ d
                    constant = 0xca62_c1d6
                }
                let next = (a << 5 | a >> 27) &+ function &+ e &+ constant &+ words[index]
                e = d
                d = c
                c = b << 30 | b >> 2
                b = a
                a = next
            }
            state[0] &+= a
            state[1] &+= b
            state[2] &+= c
            state[3] &+= d
            state[4] &+= e
        }
        return bigEndianBytes(state)
    }
}

enum SHA256 {
    private static let constants: [UInt32] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ]

    static func hash(_ message: ArraySlice<UInt8>) -> [UInt8] {
        let constants = SHA256.constants
        var state: [UInt32] = [
            0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
        ]
        var words = [UInt32](repeating: 0, count: 64)
        func rotated(_ value: UInt32, _ count: UInt32) -> UInt32 {
            value >> count | value << (32 - count)
        }
        forEachPaddedBlock(of: message, blockByteCount: 64, lengthByteCount: 8) { block in
            bigEndianWords32(block, into: &words)
            for index in 16..<64 {
                let w15 = words[index - 15]
                let w2 = words[index - 2]
                let s0 = rotated(w15, 7) ^ rotated(w15, 18) ^ w15 >> 3
                let s1 = rotated(w2, 17) ^ rotated(w2, 19) ^ w2 >> 10
                words[index] = words[index - 16] &+ s0 &+ words[index - 7] &+ s1
            }
            var (a, b, c, d) = (state[0], state[1], state[2], state[3])
            var (e, f, g, h) = (state[4], state[5], state[6], state[7])
            for index in 0..<64 {
                let s1 = rotated(e, 6) ^ rotated(e, 11) ^ rotated(e, 25)
                let choice = (e & f) ^ (~e & g)
                let first = h &+ s1 &+ choice &+ constants[index] &+ words[index]
                let s0 = rotated(a, 2) ^ rotated(a, 13) ^ rotated(a, 22)
                let majority = (a & b) ^ (a & c) ^ (b & c)
                let second = s0 &+ majority
                h = g
                g = f
                f = e
                e = d &+ first
                d = c
                c = b
                b = a
                a = first &+ second
            }
            state[0] &+= a
            state[1] &+= b
            state[2] &+= c
            state[3] &+= d
            state[4] &+= e
            state[5] &+= f
            state[6] &+= g
            state[7] &+= h
        }
        return bigEndianBytes(state)
    }
}

enum SHA512 {
    static let initialSHA512: [UInt64] = [
        0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
    ]

    static let initialSHA384: [UInt64] = [
        0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507, 0x9159_015a_3070_dd17, 0x152f_ecd8_f70e_5939,
        0x6733_2667_ffc0_0b31, 0x8eb4_4a87_6858_1511, 0xdb0c_2e0d_64f9_8fa7, 0x47b5_481d_befa_4fa4,
    ]

    private static let constants: [UInt64] = [
        0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
    ]

    static func hash(_ message: ArraySlice<UInt8>, initial: [UInt64]) -> [UInt8] {
        let constants = SHA512.constants
        var state = initial
        var words = [UInt64](repeating: 0, count: 80)
        func rotated(_ value: UInt64, _ count: UInt64) -> UInt64 {
            value >> count | value << (64 - count)
        }
        forEachPaddedBlock(of: message, blockByteCount: 128, lengthByteCount: 16) { block in
            var position = block.startIndex
            for word in 0..<16 {
                var value: UInt64 = 0
                for _ in 0..<8 {
                    value = value << 8 | UInt64(block[position])
                    position += 1
                }
                words[word] = value
            }
            for index in 16..<80 {
                let w15 = words[index - 15]
                let w2 = words[index - 2]
                let s0 = rotated(w15, 1) ^ rotated(w15, 8) ^ w15 >> 7
                let s1 = rotated(w2, 19) ^ rotated(w2, 61) ^ w2 >> 6
                words[index] = words[index - 16] &+ s0 &+ words[index - 7] &+ s1
            }
            var (a, b, c, d) = (state[0], state[1], state[2], state[3])
            var (e, f, g, h) = (state[4], state[5], state[6], state[7])
            for index in 0..<80 {
                let s1 = rotated(e, 14) ^ rotated(e, 18) ^ rotated(e, 41)
                let choice = (e & f) ^ (~e & g)
                let first = h &+ s1 &+ choice &+ constants[index] &+ words[index]
                let s0 = rotated(a, 28) ^ rotated(a, 34) ^ rotated(a, 39)
                let majority = (a & b) ^ (a & c) ^ (b & c)
                let second = s0 &+ majority
                h = g
                g = f
                f = e
                e = d &+ first
                d = c
                c = b
                b = a
                a = first &+ second
            }
            state[0] &+= a
            state[1] &+= b
            state[2] &+= c
            state[3] &+= d
            state[4] &+= e
            state[5] &+= f
            state[6] &+= g
            state[7] &+= h
        }
        return bigEndianBytes(state)
    }
}
