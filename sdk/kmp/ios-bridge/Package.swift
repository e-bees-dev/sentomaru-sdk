// swift-tools-version:6.0
// K3 (docs/sdk/kmp-desenho.md §4.2, option I-A): the @objc facade that lets Kotlin/Native cinterop (Objective-C headers
// only) reach the Swift-only SDK. No logic of its own: it types the calls of `SentomaruHybridBridge` (sdk/ios-hybrid-core),
// which already dispatches hybrid-bridge-v1 over `Sentomaru` (sdk/ios). macOS is a platform only so `swift test` runs on the host.
import PackageDescription

let package = Package(
    name: "SentomaruKmpBridge",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [
        .library(name: "SentomaruKmpBridge", type: .dynamic, targets: ["SentomaruKmpBridge"]),
    ],
    dependencies: [
        .package(path: "../../ios"),
        .package(path: "../../ios-hybrid-core"),
    ],
    targets: [
        .target(name: "SentomaruKmpBridge",
                dependencies: [.product(name: "Sentomaru", package: "ios"),
                               .product(name: "SentomaruHybridCore", package: "ios-hybrid-core")],
                path: "Sources/SentomaruKmpBridge"),
        .testTarget(name: "SentomaruKmpBridgeTests", dependencies: ["SentomaruKmpBridge",
                               .product(name: "Sentomaru", package: "ios"),
                               .product(name: "SentomaruHybridCore", package: "ios-hybrid-core")],
                    path: "Tests/SentomaruKmpBridgeTests"),
    ],
    swiftLanguageModes: [.v6]
)
