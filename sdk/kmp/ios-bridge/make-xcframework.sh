#!/usr/bin/env bash
# K4: build the facade (with `Sentomaru` inside, static) for iOS device + simulator, make an XCFramework and a consumer
# Package.swift with a path-based binaryTarget (decision 3 of docs/sdk/kmp-desenho.md §12). Nothing is signed or uploaded here;
# the signed package of docs/devsecops/adr-0004-sdk-registry.md carries the result. Usage: make-xcframework.sh <out-dir> (new/empty).
set -euo pipefail
out="${1:?usage: make-xcframework.sh <out-dir>}"
# a relative <out-dir> is the caller's, so it is resolved before the cd below
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
cd "$(dirname "$0")"
[ -z "$(ls -A "$out" 2>/dev/null || true)" ] || { echo "make-xcframework: $out must be new or empty" >&2; exit 1; }
mkdir -p "$out" build
# The signed package must carry no build-machine path (scan_dist_names.py): no coverage counters (xcodebuild turns them on for a package
# scheme; they name every source file by absolute path) and the repository root is mapped to /src in whatever else the compiler records.
root="$(cd ../../.. && pwd)"
args=()
for sdk in iphoneos iphonesimulator; do
  case "$sdk" in iphoneos) dest='generic/platform=iOS' ;; *) dest='generic/platform=iOS Simulator' ;; esac
  xcodebuild -scheme SentomaruKmpBridge -destination "$dest" -configuration Release -derivedDataPath "build/dd-$sdk" \
    CODE_SIGNING_ALLOWED=NO CLANG_COVERAGE_MAPPING=NO CLANG_ENABLE_CODE_COVERAGE=NO \
    OTHER_SWIFT_FLAGS="\$(inherited) -file-prefix-map $root=/src -debug-prefix-map $root=/src" build > "build/xcodebuild-$sdk.log" 2>&1 || { tail -40 "build/xcodebuild-$sdk.log"; exit 1; }
  args+=(-framework "build/dd-$sdk/Build/Products/Release-$sdk/PackageFrameworks/SentomaruKmpBridge.framework")
done
xcodebuild -create-xcframework "${args[@]}" -output "$out/SentomaruKmpBridge.xcframework" > /dev/null
# xcodebuild lists the libraries of Info.plist in a different order from one run to the next (the binaries are identical): sort them, so
# two builds of the same source give the same zip (checked on 26/11/2026: with this, the package digests are equal across two clean builds).
python3 - "$out/SentomaruKmpBridge.xcframework/Info.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    plist = plistlib.load(f)
plist["AvailableLibraries"].sort(key=lambda lib: lib["LibraryIdentifier"])
with open(path, "wb") as f:
    plistlib.dump(plist, f, sort_keys=True)
PY
cat > "$out/Package.swift" <<'SWIFT'
// swift-tools-version:6.0
// Consumer package of the signed Sentomaru KMP package: the facade (with the Sentomaru iOS SDK inside) as a binary target.
// Link-only: the Kotlin/Native klib of the KMP module refers to its Objective-C classes; there is no Swift module to import.
import PackageDescription

let package = Package(
    name: "SentomaruKmpBridge",
    platforms: [.iOS(.v15)],
    products: [.library(name: "SentomaruKmpBridge", targets: ["SentomaruKmpBridge"])],
    targets: [.binaryTarget(name: "SentomaruKmpBridge", path: "SentomaruKmpBridge.xcframework")]
)
SWIFT
echo "xcframework in $out"
