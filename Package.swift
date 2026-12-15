// swift-tools-version:5.9
// Swift 5.9 and 5.10 build with this manifest. Swift 6 and later use Package@swift-6.0.swift, which is the same but
// builds in the Swift 6 language mode: keep the two in step.

import PackageDescription

let package = Package(
    name: "MimeReader",
    products: [
        .library(name: "MimeReader", targets: ["MimeReader"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hughbe/CodePages", from: "1.0.2"),
    ],
    targets: [
        .target(name: "MimeReader", dependencies: ["CodePages"]),
        .testTarget(
            name: "MimeReaderTests",
            dependencies: ["CodePages", "MimeReader"],
            resources: [.process("Resources")]),
    ]
)
