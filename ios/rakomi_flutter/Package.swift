// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "rakomi_flutter",
    platforms: [
        .iOS("15.0")
    ],
    products: [
        .library(name: "rakomi-flutter", targets: ["rakomi_flutter"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "rakomi_flutter",
            dependencies: []
        )
    ]
)
