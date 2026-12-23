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

import SwiftASN1
@_spi(CMS) import X509

/// Runs verification in Wasm, where `Int` has 32 bits, on valid, forged and changed input. A trap ends the program
/// with an error, as it would end every request in a Wasm host.
@main
struct EmbeddedTests {
    static let now = try! GeneralizedTime(
        year: validationYear,
        month: validationMonth,
        day: 1,
        hours: 0,
        minutes: 0,
        seconds: 0,
        fractionalSeconds: 0
    )

    static func main() async {
        await acceptsValidChains()
        await rejectsForgedChains()
        await verifiesMessageSignatures()
        await rejectsEachChangedByte()
        await rejectsCutAndNestedInput()
        await survivesChangedInput()
        print("passed")
    }

    static func acceptsValidChains() async {
        require(await isValid(p256Leaf, intermediates: [p256Intermediate], root: p256Root), "P-256")
        require(await isValid(p256Intermediate, root: p256Root), "P-256 intermediate")
        require(await isValid(p384Leaf, root: p384Root), "P-384")
        require(await isValid(p521Leaf, root: p521Root), "P-521")
        require(await isValid(rsaLeaf, root: rsaRoot), "RSA")

        let leaf = certificate(p256Leaf)
        require(leaf.notValidBeforeGeneralizedTime < now && now < leaf.notValidAfterGeneralizedTime, "validity")
        require(leaf.subject == (try? DistinguishedName { CommonName("P256 Leaf") }), "subject")
        require(leaf.issuer == certificate(p256Intermediate).subject, "issuer")
    }

    static func rejectsForgedChains() async {
        require(await !isValid(p256Leaf, root: p256Root), "missing intermediate")
        require(await !isValid(p256Leaf, intermediates: [p256Intermediate], root: otherRoot), "other root")
        require(
            await !isValid(otherRootLeaf, intermediates: [p256Intermediate], root: p256Root),
            "root of the same name"
        )
        require(await !isValid(forgedLeaf, intermediates: [p256Intermediate], root: p256Root), "forged leaf")
        require(
            await !isValid(leafOfLeaf, intermediates: [p256Leaf, p256Intermediate], root: p256Root),
            "issuer that is not an authority"
        )
        require(await !isValid(p384Leaf, root: p256Root), "root of another curve")
        require(await !isValid(rsaLeaf, root: p256Root), "root of another algorithm")
        require(await !isValid(loopLeaf, intermediates: [loopA, loopB], root: p256Root), "loop")

        require(await !isValid(expiredLeaf, intermediates: [p256Intermediate], root: p256Root), "expired")
        let early = try! GeneralizedTime(
            year: validationYear - 1,
            month: 1,
            day: 1,
            hours: 0,
            minutes: 0,
            seconds: 0,
            fractionalSeconds: 0
        )
        require(await !isValid(p256Leaf, intermediates: [p256Intermediate], root: p256Root, at: early), "not valid yet")
        let late = try! GeneralizedTime(
            year: validationYear + 2,
            month: 1,
            day: 1,
            hours: 0,
            minutes: 0,
            seconds: 0,
            fractionalSeconds: 0
        )
        require(
            await !isValid(p256Leaf, intermediates: [p256Intermediate], root: p256Root, at: late),
            "not valid any more"
        )

        // Without swift-crypto there is no code that verifies Ed25519, so these must fail.
        require(await !isValid(ed25519Leaf, root: ed25519Root), "Ed25519")
    }

    static func verifiesMessageSignatures() async {
        require(await signer(ofAttached: attachedSignature, root: p256Root) == certificate(p256Leaf), "attached")
        require(await signer(ofAttached: attachedSignature, root: otherRoot) == nil, "attached, other root")
        require(await signer(ofAttached: detachedSignature, root: rsaRoot) == nil, "attached without content")

        require(await signer(of: data, detached: detachedSignature, root: rsaRoot) == certificate(rsaLeaf), "detached")
        require(await signer(of: data + [0], detached: detachedSignature, root: rsaRoot) == nil, "other content")
        require(await signer(of: data, detached: detachedSignature, root: p256Root) == nil, "detached, other root")

        guard
            let signature = try? CMSSignature(derEncoded: attachedSignature),
            let signers = try? signature.signers
        else { fatalError("signers") }
        require(signers.count == 1 && signers[0].certificate == certificate(p256Leaf), "signer")
        require(signers[0].signingGeneralizedTime == now, "signing time")
    }

    /// Every byte of a certificate is under its signature, is its signature or says how to read them.
    static func rejectsEachChangedByte() async {
        for index in p256Leaf.indices {
            var changed = p256Leaf
            changed[index] ^= 1 << UInt8(index % 8)
            require(await !isValid(changed, intermediates: [p256Intermediate], root: p256Root), "changed leaf")
        }
        for index in p256Intermediate.indices {
            var changed = p256Intermediate
            changed[index] ^= 1 << UInt8(index % 8)
            require(await !isValid(p256Leaf, intermediates: [changed], root: p256Root), "changed intermediate")
        }
        for index in rsaLeaf.indices {
            var changed = rsaLeaf
            changed[index] ^= 1 << UInt8(index % 8)
            require(await !isValid(changed, root: rsaRoot), "changed RSA leaf")
        }
    }

    static func rejectsCutAndNestedInput() async {
        for count in p256Leaf.indices {
            require((try? Certificate(derEncoded: Array(p256Leaf[..<count]))) == nil, "cut certificate")
        }
        for count in attachedSignature.indices {
            let cut = Array(attachedSignature[..<count])
            require(await signer(ofAttached: cut, root: p256Root) == nil, "cut signature")
        }
        // Nested deeper than the parser allows, with and without the right lengths.
        var inputs = [nestedSequences(depth: 60), nestedSequences(depth: 5_000)]
        for item: [UInt8] in [[0x30, 0x80], [0x30, 0x84], [0xa0, 0x80], [0x31, 0x82, 0xff, 0xff]] {
            inputs.append((0..<30_000).flatMap { _ in item })
        }
        for input in inputs {
            require((try? Certificate(derEncoded: input)) == nil, "nested certificate")
            require(await signer(ofAttached: input, root: p256Root) == nil, "nested signature")
            require(await signer(of: data, detached: input, root: p256Root) == nil, "nested detached signature")
        }
    }

    /// Changed input may trap nowhere, and no change makes another certificate valid.
    static func survivesChangedInput() async {
        var generator = SeededGenerator()
        let leaf = certificate(p256Leaf)
        for _ in 0..<changedInputCount {
            let changedLeaf = mutated(p256Leaf, using: &generator)
            require(await !isValid(changedLeaf, intermediates: [p256Intermediate], root: p256Root), "random leaf")
            let changedIntermediate = mutated(p256Intermediate, using: &generator)
            require(
                await !isValid(p256Leaf, intermediates: [changedIntermediate], root: p256Root),
                "random intermediate"
            )
            require(await !isValid(mutated(rsaLeaf, using: &generator), root: rsaRoot), "random RSA leaf")

            // Not all of a signed message is under its signature, but nobody else can become its signer.
            let attached = await signer(ofAttached: mutated(attachedSignature, using: &generator), root: p256Root)
            require(attached == nil || attached == leaf, "random attached signature")
            let detached = await signer(
                of: data,
                detached: mutated(detachedSignature, using: &generator),
                root: rsaRoot
            )
            require(detached == nil || detached == certificate(rsaLeaf), "random detached signature")
            // Without tail calls, awaits that never suspend make the stack grow.
            await Task.yield()
        }
    }

    static var changedInputCount: Int { 4_000 }

    static func isValid(
        _ leaf: [UInt8],
        intermediates: [[UInt8]] = [],
        root: [UInt8],
        at time: GeneralizedTime = now
    ) async -> Bool {
        guard let leaf = try? Certificate(derEncoded: leaf) else { return false }
        var store = CertificateStore()
        for intermediate in intermediates {
            // A chain with an intermediate that cannot be read is like one without it.
            if let intermediate = try? Certificate(derEncoded: intermediate) {
                store.append(intermediate)
            }
        }
        var verifier = Verifier(rootCertificates: CertificateStore([certificate(root)])) {
            RFC5280Policy(fixedExpiryValidationTime: time)
        }
        guard case .validCertificate(let chain) = await verifier.validate(leaf: leaf, intermediates: store) else {
            return false
        }
        require(chain.leaf == leaf && chain.root == certificate(root), "chain")
        return true
    }

    static func signer(ofAttached signature: [UInt8], root: [UInt8]) async -> Certificate? {
        let result = await CMS.isValidAttachedSignature(
            signatureBytes: signature,
            trustRoots: CertificateStore([certificate(root)])
        ) {
            RFC5280Policy(fixedExpiryValidationTime: now)
        }
        guard case .success(let valid) = result else { return nil }
        return valid.signer
    }

    static func signer(of data: [UInt8], detached signature: [UInt8], root: [UInt8]) async -> Certificate? {
        let result = await CMS.isValidSignature(
            dataBytes: data,
            signatureBytes: signature,
            trustRoots: CertificateStore([certificate(root)])
        ) {
            RFC5280Policy(fixedExpiryValidationTime: now)
        }
        guard case .success(let valid) = result else { return nil }
        return valid.signer
    }

    static func certificate(_ bytes: [UInt8]) -> Certificate {
        guard let certificate = try? Certificate(derEncoded: bytes) else { fatalError("fixture") }
        return certificate
    }

    static func require(_ condition: Bool, _ name: String) {
        if !condition {
            print("failed: \(name)")
            fatalError()
        }
    }
}
