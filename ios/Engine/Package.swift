// swift-tools-version:5.9
// The spam engine as a Swift package, so `swift test` can check it on a Mac
// (GitHub Actions). The iPhone app and its filter compile these same files.
import PackageDescription

let package = Package(
    name: "AntiSpamEngine",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "AntiSpamEngine", targets: ["AntiSpamEngine"])],
    targets: [
        .target(name: "AntiSpamEngine", path: "Sources/AntiSpamEngine"),
        .testTarget(name: "AntiSpamEngineTests", dependencies: ["AntiSpamEngine"], path: "Tests/AntiSpamEngineTests"),
    ]
)
