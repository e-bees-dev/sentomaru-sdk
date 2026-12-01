#!/usr/bin/env bash
# K1 probe: build the @objc facade for the iOS Simulator and stage what Kotlin/Native cinterop and the linker need.
set -euo pipefail
cd "$(dirname "$0")"
xcodebuild -scheme SentomaruKmpProbeBridge -destination 'generic/platform=iOS Simulator' -derivedDataPath build/dd \
  CODE_SIGNING_ALLOWED=NO build > build/xcodebuild.log 2>&1 || { tail -40 build/xcodebuild.log; exit 1; }
mkdir -p build/headers build/frameworks/iphonesimulator
cp "$(find build/dd -path '*Objects-normal/arm64/SentomaruKmpProbeBridge-Swift.h' | head -1)" build/headers/
rm -rf build/frameworks/iphonesimulator/SentomaruKmpProbeBridge.framework
cp -R build/dd/Build/Products/Debug-iphonesimulator/PackageFrameworks/SentomaruKmpProbeBridge.framework build/frameworks/iphonesimulator/
echo "bridge staged in $(pwd)/build"
