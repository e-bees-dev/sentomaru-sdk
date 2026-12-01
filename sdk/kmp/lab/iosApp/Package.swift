// swift-tools-version:6.0
// L1: the iOS host of the lab, as Swift sources over the Kotlin framework `LabApp`. A real app is an Xcode App project
// that adds this file's sources, the KMP package (Package.swift of the signed `sentomaru-kmp-ios` archive, product SentomaruKmpBridge)
// and embeds LabApp.framework (`embedAndSignAppleFrameworkForXcode`). No .xcodeproj is kept here.
import PackageDescription

let package = Package(
    name: "Lab",
    platforms: [.iOS(.v15)],
    products: [.library(name: "Lab", targets: ["Lab"])],
    targets: [.target(name: "Lab", path: "Sources/Lab")],
    swiftLanguageModes: [.v6]
)
