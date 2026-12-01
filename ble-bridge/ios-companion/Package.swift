// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BleBridgeCompanion",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(
            name: "BleBridgeCompanion",
            targets: ["BleBridgeCompanion"]
        ),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "BleBridgeCompanion",
            dependencies: [],
            path: "Sources"
        ),
        .testTarget(
            name: "BleBridgeCompanionTests",
            dependencies: ["BleBridgeCompanion"],
            path: "Tests"
        ),
    ]
)
