// swift-tools-version:6.0
// Laboratório de eventos (iOS nativo): a lógica dos botões (EventLabKit) testa no host macOS (`swift test`), sem iPhone, sem rede e
// sem HML. O app (App/) é montado por build-event-lab.sh com os mesmos fontes. Não é produto.
import PackageDescription

let package = Package(
    name: "EventLab",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [.library(name: "EventLabKit", targets: ["EventLabKit"])],
    dependencies: [.package(path: "../..")],
    targets: [
        .target(name: "EventLabKit", dependencies: [.product(name: "Sentomaru", package: "ios")], path: "Sources/EventLabKit"),
        .testTarget(name: "EventLabKitTests", dependencies: ["EventLabKit"], path: "Tests/EventLabKitTests"),
    ],
    swiftLanguageModes: [.v5]
)
