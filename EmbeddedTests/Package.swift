// swift-tools-version:6.2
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

import PackageDescription

// A program instead of a test target, because neither XCTest nor Swift Testing supports Embedded Swift.
let package = Package(
    name: "EmbeddedTests",
    platforms: [
        .macOS(.v10_15)
    ],
    dependencies: [
        // Without the `SwiftCrypto` trait, as Embedded Swift needs.
        .package(name: "swift-certificates", path: "..", traits: []),
        .package(
            url: "https://github.com/zunda-pixel/swift-asn1.git",
            revision: "c0e01cbbbec1eaa5266e9e1f846c3cd0d73e4270"
        ),
    ],
    targets: [
        .executableTarget(
            name: "EmbeddedTests",
            dependencies: [
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
            ],
            linkerSettings: [
                // Embedded Swift leaves the tables out that comparing and hashing strings needs.
                .linkedLibrary("swiftUnicodeDataTables", .when(platforms: [.wasi]))
            ]
        )
    ]
)
