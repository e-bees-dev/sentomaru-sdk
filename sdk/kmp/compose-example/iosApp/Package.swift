// swift-tools-version:6.0
// K5: the iOS host of the Compose example, as Swift sources over the Kotlin framework `ComposeApp`. A real app is an Xcode App project
// that adds this file's sources, the KMP package (Package.swift of the signed `sentomaru-kmp-ios` archive, product SentomaruKmpBridge)
// and embeds ComposeApp.framework (`embedAndSignAppleFrameworkForXcode`). No .xcodeproj is kept here.
import PackageDescription

let package = Package(
    name: "ComposeExample",
    platforms: [.iOS(.v15)],
    products: [.library(name: "ComposeExample", targets: ["ComposeExample"])],
    targets: [.target(name: "ComposeExample", path: "Sources/ComposeExample")],
    swiftLanguageModes: [.v6]
)
