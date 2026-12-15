// swift-tools-version:6.0
// Swift 6 and later build with this manifest, in the Swift 6 language mode. Swift 5.9 and 5.10 use Package.swift, which
// is the same apart from the language mode: keep the two in step.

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
    ],
    swiftLanguageModes: [.v6]
)
