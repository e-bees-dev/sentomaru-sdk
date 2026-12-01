// swift-tools-version:6.0
// K1 (docs/sdk/kmp-desenho.md §13): DISPOSABLE probe. An @objc facade of ONE method (`state`) over sdk/ios, so that
// Kotlin/Native cinterop (which reads Objective-C headers only) can reach the Swift-only SDK. Not a product.
import PackageDescription

let package = Package(
    name: "SentomaruKmpProbeBridge",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [
        .library(name: "SentomaruKmpProbeBridge", type: .dynamic, targets: ["SentomaruKmpProbeBridge"]),
    ],
    dependencies: [
        .package(path: "../../ios"),
    ],
    targets: [
        .target(name: "SentomaruKmpProbeBridge", dependencies: [.product(name: "Sentomaru", package: "ios")],
                path: "Sources/SentomaruKmpProbeBridge"),
    ],
    swiftLanguageModes: [.v6]
)
