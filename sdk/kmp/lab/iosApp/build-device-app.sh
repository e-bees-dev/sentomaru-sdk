#!/bin/bash
# Laboratório KMP (iOS, aparelho): monta out/SentomaruKmpLab.app com swiftc, como sdk/ios/Lab/EventLab/build-event-lab.sh, sem projeto Xcode.
# Passos: (1) Gradle liga o LabApp.framework estático de iosArm64 (Kotlin + Compose + módulo KMP); (2) swiftc compila o SDK Swift, o
# SentomaruHybridCore, o bridge @objc do KMP, o host Lab e o App; (3) o link junta tudo. Assinar e instalar: sign-install-kmp-lab.sh.
# Pré-requisitos: módulo KMP e klibs publicados no Maven local (sdk/kmp/README.md) e, para o appData, lab-config.json ao lado deste script (ignorado pelo Git).
# usage: build-device-app.sh [Release|Debug]
set -euo pipefail
cd "$(dirname "$0")"
CFG=${1:-Release}
ROOT=$(cd ../../../.. && pwd)
export ANDROID_HOME=${ANDROID_HOME:-$HOME/Library/Android/sdk}
"$ROOT/sdk/android/gradlew" --offline -p "$ROOT/sdk/kmp/lab" ":shared:link${CFG}FrameworkIosArm64"
FW_DIR=$(cd "../shared/build/bin/iosArm64/$(echo "$CFG" | tr 'A-Z' 'a-z')Framework" && pwd)
SDK=$(xcrun --sdk iphoneos --show-sdk-path); T=arm64-apple-ios15.0
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruKmpLab.app"
IOS=$ROOT/sdk/ios/Sources; HYB=$ROOT/sdk/ios-hybrid-core/Sources; BR=$ROOT/sdk/kmp/ios-bridge/Sources
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
mod() { # mod <nome> <fontes...>: módulo Swift como biblioteca estática (objeto) mais .swiftmodule
  local n=$1; shift
  xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name "$n" -emit-module -emit-module-path "$OUT/mods/$n.swiftmodule" -wmo -c "$@" -o "$OUT/$n.o"
}
mod SentomaruCore "$IOS"/SentomaruCore/*.swift
mod Sentomaru "$IOS"/Sentomaru/*.swift "$IOS"/Sentomaru/*/*.swift
mod SentomaruHybridCore "$HYB"/SentomaruHybridCore/*.swift
mod SentomaruKmpBridge "$BR"/SentomaruKmpBridge/*.swift
xcrun swiftc "${common[@]}" -I "$OUT/mods" -F "$FW_DIR" -module-name Lab -emit-module -emit-module-path "$OUT/mods/Lab.swiftmodule" -wmo -c Sources/Lab/*.swift -o "$OUT/Lab.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -F "$FW_DIR" -module-name SentomaruKmpLab -wmo -c App/*.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT"/SentomaruCore.o "$OUT"/Sentomaru.o "$OUT"/SentomaruHybridCore.o "$OUT"/SentomaruKmpBridge.o "$OUT"/Lab.o "$OUT"/app.o \
  -F "$FW_DIR" -framework LabApp -o "$OUT/SentomaruKmpLab.app/SentomaruKmpLab" \
  -framework UIKit -framework SwiftUI -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony \
  -framework CallKit -framework LocalAuthentication -framework Metal -framework MetalKit -framework QuartzCore -framework CoreGraphics -framework CoreText \
  -framework CoreFoundation -framework CoreServices -framework IOSurface -framework AVFoundation -framework UniformTypeIdentifiers -lc++ -lz -lsqlite3
cp Info.plist "$OUT/SentomaruKmpLab.app/Info.plist"
[ -f lab-config.json ] && cp lab-config.json "$OUT/SentomaruKmpLab.app/lab-config.json" || true
echo "built $OUT/SentomaruKmpLab.app (iphoneos, $CFG, sem assinatura)"
