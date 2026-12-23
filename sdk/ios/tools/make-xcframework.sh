#!/usr/bin/env bash
# Binary Swift Package of the native iOS SDK: Sentomaru.xcframework and SentomaruCore.xcframework (dynamic, device + simulator, stable
# module interface) and a Package.swift with two path-based binaryTargets, a drop-in for the source package (same package, product and
# module names). macOS with Xcode only. Builds; signs and uploads nothing: sdk-release.yml
# (with_ios) packs the result in the signed set. Usage: make-xcframework.sh <out-dir> (new/empty).
#
# Two frameworks, not one: the public API of Sentomaru re-exports SentomaruCore, so its module interface imports that module. Each target
# is built as a dynamic product of a package of its own, over the SAME sources (links, nothing copied or edited).
set -euo pipefail
[[ "$(uname)" == Darwin ]] || { echo "make-xcframework: macOS with Xcode only" >&2; exit 2; }
out="${1:?usage: make-xcframework.sh <out-dir>}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
ios="$(cd "$(dirname "$0")/.." && pwd -P)"
root="$(cd "$ios/../.." && pwd -P)"
[ -z "$(ls -A "$out" 2>/dev/null || true)" ] || { echo "make-xcframework: $out must be new or empty" >&2; exit 1; }
version="$(sed -n 's/.*static let sdkVersion = "\([^"]*\)".*/\1/p' "$ios/Sources/Sentomaru/EnrollmentBody.swift")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ ]] || { echo "make-xcframework: no version in EnrollmentBody.swift" >&2; exit 1; }
mkdir -p "$out"
work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/SentomaruCore/Sources" "$work/Sentomaru/Sources"
ln -s "$ios/Sources/SentomaruCore" "$work/SentomaruCore/Sources/SentomaruCore"
ln -s "$ios/Sources/Sentomaru" "$work/Sentomaru/Sources/Sentomaru"
cat > "$work/SentomaruCore/Package.swift" <<'SWIFT'
// swift-tools-version:6.0
import PackageDescription
let package = Package(name: "SentomaruCore", platforms: [.iOS(.v15)],
    products: [.library(name: "SentomaruCore", type: .dynamic, targets: ["SentomaruCore"])],
    targets: [.target(name: "SentomaruCore")], swiftLanguageModes: [.v6])
SWIFT
cat > "$work/Sentomaru/Package.swift" <<'SWIFT'
// swift-tools-version:6.0
import PackageDescription
let package = Package(name: "Sentomaru", platforms: [.iOS(.v15)],
    products: [.library(name: "Sentomaru", type: .dynamic, targets: ["Sentomaru"])],
    dependencies: [.package(path: "../SentomaruCore")],
    targets: [.target(name: "Sentomaru", dependencies: [.product(name: "SentomaruCore", package: "SentomaruCore")],
                      exclude: ["PrivacyInfo.xcprivacy"])], swiftLanguageModes: [.v6])
SWIFT

build_slice() {  # build_slice <iphoneos|iphonesimulator>
  local sdk="$1" dest='generic/platform=iOS' module framework
  [ "$sdk" = iphoneos ] || dest='generic/platform=iOS Simulator'
  # No coverage counters and no build-machine path in what leaves (scan_dist_names.py), as in sdk/kmp/ios-bridge/make-xcframework.sh.
  (cd "$work/Sentomaru" && xcodebuild -scheme Sentomaru -destination "$dest" -configuration Release -derivedDataPath "$work/dd-$sdk" \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES CODE_SIGNING_ALLOWED=NO CLANG_COVERAGE_MAPPING=NO CLANG_ENABLE_CODE_COVERAGE=NO \
    OTHER_SWIFT_FLAGS="\$(inherited) -file-prefix-map $root=/src -debug-prefix-map $root=/src -file-prefix-map $work=/build -debug-prefix-map $work=/build" \
    build) > "$work/$sdk.log" 2>&1 || { grep -E "error:" "$work/$sdk.log" | sort -u | head -20 >&2; echo "make-xcframework: build failed ($sdk)" >&2; return 1; }
  for module in SentomaruCore Sentomaru; do
    framework="$work/dd-$sdk/Build/Products/Release-$sdk/PackageFrameworks/$module.framework"
    # SwiftPM leaves the module beside the framework. Only the public interface travels: the .swiftmodule binds the consumer to this
    # compiler, and the package and private interfaces and the ABI dump are not API. The .swiftdoc stays out: it carries the source
    # comments, with issue numbers and design notes (the price: no Quick Help in Xcode for these types).
    mkdir -p "$framework/Modules/$module.swiftmodule"
    find "$work/dd-$sdk/Build/Products/Release-$sdk/$module.swiftmodule" -type f -name '*.swiftinterface' \
      ! -name '*.package.swiftinterface' ! -name '*.private.swiftinterface' -exec cp {} "$framework/Modules/$module.swiftmodule/" \;
    # The version is the SDK's (Apple takes only X.Y.Z here), and the keys are sorted: xcodebuild writes them in a random order.
    python3 - "$framework/Info.plist" "${version%%-*}" <<'PY'
import plistlib, sys
path, version = sys.argv[1:]
with open(path, "rb") as f:
    plist = plistlib.load(f)
plist["CFBundleShortVersionString"] = plist["CFBundleVersion"] = version
with open(path, "wb") as f:
    plistlib.dump(plist, f, sort_keys=True)
PY
  done
  cp "$ios/Sources/Sentomaru/PrivacyInfo.xcprivacy" "$work/dd-$sdk/Build/Products/Release-$sdk/PackageFrameworks/Sentomaru.framework/"
}
# The two slices share no build directory, so they build at the same time.
build_slice iphoneos & device=$!
build_slice iphonesimulator & simulator=$!
failed=0
wait "$device" || failed=1
wait "$simulator" || failed=1
[ "$failed" = 0 ] || exit 1

for module in SentomaruCore Sentomaru; do
  xcodebuild -create-xcframework \
    -framework "$work/dd-iphoneos/Build/Products/Release-iphoneos/PackageFrameworks/$module.framework" \
    -framework "$work/dd-iphonesimulator/Build/Products/Release-iphonesimulator/PackageFrameworks/$module.framework" \
    -output "$out/$module.xcframework" > /dev/null
  # Same reason as the KMP script: xcodebuild orders the libraries differently from one run to the next.
  python3 - "$out/$module.xcframework/Info.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    plist = plistlib.load(f)
plist["AvailableLibraries"].sort(key=lambda lib: lib["LibraryIdentifier"])
with open(path, "wb") as f:
    plistlib.dump(plist, f, sort_keys=True)
PY
done
cat > "$out/Package.swift" <<'SWIFT'
// swift-tools-version:6.0
// Binary Sentomaru SDK for iOS, from the signed distribution: check the signed set (verify_sdk.py --with-ios) before you add this package.
import PackageDescription

let package = Package(
    name: "Sentomaru",
    platforms: [.iOS(.v15)],
    products: [.library(name: "Sentomaru", targets: ["Sentomaru", "SentomaruCore"])],
    targets: [
        .binaryTarget(name: "Sentomaru", path: "Sentomaru.xcframework"),
        .binaryTarget(name: "SentomaruCore", path: "SentomaruCore.xcframework"),
    ]
)
SWIFT
echo "xcframeworks in $out"
