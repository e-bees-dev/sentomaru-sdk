// swift-tools-version:6.0
// K0 (docs/sdk/kmp-uso-nativo.md): the iOS side of the example, as Swift sources over the NATIVE package `Sentomaru`.
// A real app is an Xcode App project that adds the same package and drops these files in; no .xcodeproj is kept here.
// `swift build` is not enough (the `Shared` framework is Kotlin): see the guide for the xcodebuild command.
import PackageDescription

let package = Package(
    name: "NativeExample",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [.library(name: "NativeExample", targets: ["NativeExample"])],
    dependencies: [.package(path: "../../ios")],
    targets: [
        .target(
            name: "NativeExample",
            dependencies: [.product(name: "Sentomaru", package: "ios")],
            // `import Shared` is the Kotlin framework from `:shared:linkDebugFrameworkIosSimulatorArm64`; the search path
            // comes from the build command (FRAMEWORK_SEARCH_PATHS, see the guide), not from this file.
            path: "Sources/NativeExample"
        ),
    ],
    swiftLanguageModes: [.v6]
)
