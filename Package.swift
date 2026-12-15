// swift-tools-version:5.3

import PackageDescription

let package = Package(
    name: "MimeReader",
    products: [
        .library(
            name: "MimeReader",
            targets: ["MimeReader"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hughbe/CodePages", from: "1.0.2"),
    ],
    targets: [
        .target(
            name: "MimeReader",
            dependencies: ["CodePages"]),
        .testTarget(
            name: "MimeReaderTests",
            dependencies: ["CodePages", "MimeReader"],
            resources: [.process("Resources")]),
    ]
)
