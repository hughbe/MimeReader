// swift-tools-version:5.3

import PackageDescription

let package = Package(
    name: "MimeReader",
    products: [
        .library(
            name: "MimeReader",
            targets: ["MimeReader"]),
    ],
    targets: [
        .target(
            name: "MimeReader"),
        .testTarget(
            name: "MimeReaderTests",
            dependencies: ["MimeReader"],
            resources: [.process("Resources")]),
    ]
)
