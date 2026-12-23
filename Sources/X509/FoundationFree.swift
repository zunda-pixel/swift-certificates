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

#if !SwiftCrypto
// Without the trait `SwiftCrypto` the package uses neither Foundation nor swift-crypto, so that it
// builds for Embedded Swift. These names let the code that both modes share stay as it is.

@usableFromInline
typealias Data = [UInt8]

@usableFromInline
typealias DataProtocol = Collection<UInt8>
#endif

#if !SwiftCrypto
// Embedded Swift has no reflection, so the initializers of the standard library that describe any
// value are unavailable there. These describe the values that say how to describe themselves, and
// the few other types that the descriptions in this module need.
extension String {
    @inlinable
    init<Subject: CustomStringConvertible>(describing subject: Subject) {
        self = subject.description
    }

    @inlinable
    init<Subject: CustomStringConvertible>(describing subject: Subject?) {
        self = subject.map { "Optional(\($0.description))" } ?? "nil"
    }

    @inlinable
    init(describing subject: ArraySlice<UInt8>) {
        self = "[\(subject.lazy.map { String($0) }.joined(separator: ", "))]"
    }

    @inlinable
    init<Subject: CustomStringConvertible>(reflecting subject: Subject) {
        self = subject.description
    }

    @inlinable
    init<Subject: CustomStringConvertible>(reflecting subject: Subject?) {
        self = subject.map { "Optional(\($0.description))" } ?? "nil"
    }

    @inlinable
    init(reflecting subject: String) {
        self = subject.debugDescription
    }

    @inlinable
    init<Element: CustomStringConvertible>(reflecting subject: [Element]) {
        self = "[\(subject.lazy.map { $0.description }.joined(separator: ", "))]"
    }

    @inlinable
    init(reflecting subject: [UInt8]) {
        self.init(describing: subject[...])
    }

    @inlinable
    init(reflecting subject: GeneralizedTime) {
        func padded(_ number: Int, to count: Int) -> String {
            let digits = String(number)
            return String(repeating: "0", count: Swift.max(0, count - digits.count)) + digits
        }
        self =
            "\(padded(subject.year, to: 4))-\(padded(subject.month, to: 2))-\(padded(subject.day, to: 2)) "
            + "\(padded(subject.hours, to: 2)):\(padded(subject.minutes, to: 2)):\(padded(subject.seconds, to: 2)) +0000"
    }
}
#endif

extension String {
    /// A description of an error with its type, for diagnostics.
    @inlinable
    init(reflectingError error: any Error) {
        #if SwiftCrypto
        self = String(reflecting: error)
        #else
        self = String(describingError: error)
        #endif
    }

    /// A description of an error, for messages.
    @inlinable
    init(describingError error: any Error) {
        #if SwiftCrypto
        self = String(describing: error)
        #else
        // Embedded Swift cannot describe an existential, so this names the errors of this module
        // and of SwiftASN1, which are the ones that parsing and verifying throw.
        if let error = error as? ASN1Error {
            self = error.description
        } else if let error = error as? CertificateError {
            self = error.description
        } else {
            self = "error"
        }
        #endif
    }
}
