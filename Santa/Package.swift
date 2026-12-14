// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NorthPoleSantaSuite",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "SantaCore",
            targets: ["SantaCore"]
        ),
        .executable(
            name: "NorthPoleSantaSuite",
            targets: ["SantaSuiteApp"]
        ),
        .executable(
            name: "SantaCoreVerify",
            targets: ["SantaCoreVerify"]
        )
    ],
    targets: [
        .target(
            name: "SantaCore",
            path: "Sources/SantaCore",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("Network"),
                .linkedFramework("CryptoKit")
            ]
        ),
        .executableTarget(
            name: "SantaSuiteApp",
            dependencies: ["SantaCore"],
            path: "Sources/SantaSuiteApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("UniformTypeIdentifiers")
            ]
        ),
        .executableTarget(
            name: "SantaCoreVerify",
            dependencies: ["SantaCore"],
            path: "Sources/SantaCoreVerify"
        ),
        .testTarget(
            name: "SantaCoreTests",
            dependencies: ["SantaCore"],
            path: "Tests/SantaCoreTests"
        )
    ]
)
