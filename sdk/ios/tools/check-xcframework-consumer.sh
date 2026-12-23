#!/usr/bin/env bash
# A clean project that adds the binary package of make-xcframework.sh as a customer would (a path dependency on the unpacked folder), in
# Swift 6 mode, and links it for the device and for the simulator. Usage: check-xcframework-consumer.sh <dir with Package.swift> [simulator-id]
# With a simulator id it also runs the consumer's test there. macOS with Xcode only.
set -euo pipefail
package="$(cd "${1:?usage: check-xcframework-consumer.sh <package-dir> [simulator-id]}" && pwd -P)"
simulator="${2:-}"
work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/app/Sources/Consumer" "$work/app/Tests/ConsumerTests"
cp -R "$package" "$work/sentomaru-ios"
cat > "$work/app/Package.swift" <<'SWIFT'
// swift-tools-version:6.0
import PackageDescription
let package = Package(name: "Consumer", platforms: [.iOS(.v15)],
    products: [.library(name: "Consumer", type: .dynamic, targets: ["Consumer"])],
    dependencies: [.package(name: "Sentomaru", path: "../sentomaru-ios")],
    targets: [.target(name: "Consumer", dependencies: [.product(name: "Sentomaru", package: "Sentomaru")]),
              .testTarget(name: "ConsumerTests", dependencies: ["Consumer"])], swiftLanguageModes: [.v6])
SWIFT
cat > "$work/app/Sources/Consumer/Consumer.swift" <<'SWIFT'
import Foundation
import Sentomaru

/// Only `import Sentomaru`: the names of SentomaruCore must come through its re-export.
public func scope() throws -> [String] {
    let config = try SentomaruConfig(organization: "org", app: "app", environment: "hml", allowedHosts: ["api.example.test"],
                                     enrollmentUrl: "https://api.example.test/v1/org/app/hml/installations",
                                     renewalUrl: "https://api.example.test/v1/org/app/hml/sessions")
    _ = SentomaruTransport(allowedHosts: config.allowedHosts)
    _ = SignalsCollector()
    return config.allowedHosts.sorted()
}
public func isCoreError(_ error: any Error) -> Bool { error is SentomaruError }
SWIFT
cat > "$work/app/Tests/ConsumerTests/ConsumerTests.swift" <<'SWIFT'
import Consumer
import XCTest
final class ConsumerTests: XCTestCase {
    func testTheBinaryPackageLoadsAndRuns() throws { XCTAssertEqual(["api.example.test"], try scope()) }
}
SWIFT
one() {  # one <label> <action> <destination>
  (cd "$work/app" && xcodebuild "$2" -scheme Consumer -destination "$3" -derivedDataPath "$work/dd-$1" CODE_SIGNING_ALLOWED=NO) \
    > "$work/$1.log" 2>&1 || { grep -E "error:|failed" "$work/$1.log" | sort -u | head -20 >&2; echo "consumer: $1 failed" >&2; return 1; }
  echo "consumer: $1 ok"
}
pids=()
one device build 'generic/platform=iOS' & pids+=($!)
if [ -n "$simulator" ]; then one simulator-test test "id=$simulator" & pids+=($!)
else one simulator build 'generic/platform=iOS Simulator' & pids+=($!); fi
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
exit "$failed"
