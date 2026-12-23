// swift-tools-version:6.0
// Matriz de capacidade, permissão offline (Cordova iOS): host test of the Swift copy the plugin ships (ios/Sources, vendored byte for byte by
// scripts/vendor-ios.mjs). It builds only SentomaruCore and Sentomaru, on the Mac host (`swift test`); the plugin product and its Cordova shim stay in
// sdk/cordova/Package.swift, which needs the Cordova headers and so cannot build here. Nothing in this package is copied into a consumer's project.
import PackageDescription

let package = Package(
    name: "SentomaruCordovaSwiftTests",
    platforms: [.iOS(.v15), .macOS(.v13)],
    targets: [
        .target(name: "SentomaruCore", path: "Sources/SentomaruCore"),
        .target(name: "Sentomaru", dependencies: ["SentomaruCore"], path: "Sources/Sentomaru"),
        .testTarget(name: "SentomaruCordovaTests", dependencies: ["Sentomaru", "SentomaruCore"], path: "Tests/SentomaruCordovaTests"),
    ],
    swiftLanguageModes: [.v6]
)
