// swift-tools-version:6.0
// D-22 (Cordova iOS, L18): the SwiftPM package cordova-ios 8 builds from this plugin (`<platform name="ios" package="swift">` in
// plugin.xml). The library product MUST be named like the plugin id. The SDK's Swift sources are vendored under ios/Sources by
// scripts/vendor-ios.mjs (a plugin is copied alone; ../ios is out of reach), the Cordova layer is ios-bridge/Sources (reply shaping, no
// Cordova import) and ios-bridge/Shim (the CDVPlugin subclass, the only target that imports Cordova).
import PackageDescription

let package = Package(
    name: "br.com.ebees.sentomaru.cordova",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "br.com.ebees.sentomaru.cordova", targets: ["SentomaruCordova"]),
    ],
    dependencies: [
        .package(name: "cordova-ios", url: "https://github.com/apache/cordova-ios.git", from: "8.0.0"),
    ],
    targets: [
        .target(name: "SentomaruCore", path: "ios/Sources/SentomaruCore"),
        .target(name: "Sentomaru", dependencies: ["SentomaruCore"], path: "ios/Sources/Sentomaru",
                resources: [.copy("PrivacyInfo.xcprivacy")]),
        .target(name: "SentomaruHybridCore", dependencies: ["Sentomaru"], path: "ios/Sources/SentomaruHybridCore"),
        .target(name: "SentomaruCordovaBridge", dependencies: ["SentomaruHybridCore"], path: "ios-bridge/Sources/SentomaruCordovaBridge"),
        .target(name: "SentomaruCordova",
                dependencies: ["SentomaruHybridCore", "SentomaruCordovaBridge", .product(name: "Cordova", package: "cordova-ios")],
                path: "ios-bridge/Shim"),
    ],
    swiftLanguageModes: [.v6]
)
