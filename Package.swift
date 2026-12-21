// swift-tools-version: 6.2
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
	name: "SMARTHealthCard",
	platforms: [
		// OS 26 is required for CryptoKit ML-DSA (post-quantum) signatures.
		.macOS(.v26),
		.iOS(.v26),
	],
	products: [
		// SMART Health Cards 1.x and SMART Health Links (HL7 IG v1.0.0).
		.library(
			name: "SMARTHealthCard",
			targets: ["SMARTHealthCard"]
		),
		// EXPERIMENTAL: the "SHC2" post-quantum proposal (github.com/jmandel/shc2-poc). Wire format may change.
		.library(
			name: "SHC2",
			targets: ["SHC2"]
		),
	],
	dependencies: [
		.package(url: "https://github.com/apple/FHIRModels.git", from: "0.9.4"),
	],
	targets: [
		.target(
			name: "SMARTHealthCard",
			dependencies: [
				.product(name: "ModelsR4", package: "FHIRModels"),
			],
			exclude: ["JOSE/LICENSE.txt"]
		),
		.target(
			name: "SHC2",
			dependencies: [
				"SMARTHealthCard",
				.product(name: "ModelsR4", package: "FHIRModels"),
			]
		),
		.testTarget(
			name: "SMARTHealthCardTests",
			dependencies: ["SMARTHealthCard"],
			resources: [.copy("TestData")]
		),
		.testTarget(
			name: "SHC2Tests",
			dependencies: ["SHC2", "SMARTHealthCard"],
			resources: [.copy("Vectors")]
		),
	],
	swiftLanguageModes: [.v6]
)
