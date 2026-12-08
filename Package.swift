// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SignetLicense",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "SignetLicense", targets: ["SignetLicense"])],
    dependencies: [
        // Linux only: Apple's CryptoKit API where CryptoKit itself doesn't exist.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
    ],
    targets: [
        .target(name: "SignetLicense", dependencies: [
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
        .testTarget(name: "SignetLicenseTests", dependencies: [
            "SignetLicense",
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
    ]
)
