#!/bin/bash
# w204 (G18 no iPhone): monta e assina out/SentomaruW204Device.app com um perfil de desenvolvimento JÁ existente do App ID br.com.ebees.sentomaru.lab
# (com App Attest). Não instala: instalar precisa do "sim" do dono para o aparelho.
# usage: build-w204-device.sh <lab-config.json> <profile.mobileprovision> <identidade codesign (sha1)>
set -euo pipefail
CONFIG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); PROFILE=$2; IDENTITY=$3
cd "$(dirname "$0")"
SDK=$(xcrun --sdk iphoneos --show-sdk-path); T=arm64-apple-ios15.0; SRC=../../Sources
OUT=out; APP=$OUT/SentomaruW204Device.app; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$APP"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5)
xcrun swiftc "${common[@]}" -parse-as-library -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -parse-as-library -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift -o "$OUT/sdk.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name SentomaruW204Device -wmo -c main.swift ../EventLab/App/LabPin.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$APP/SentomaruW204Device" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication -framework CoreLocation
cp Info.plist "$APP/Info.plist"; cp "$CONFIG" "$APP/lab-config.json"; cp "$PROFILE" "$APP/embedded.mobileprovision"
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o "$OUT/entitlements.plist" -
plutil -replace 'com\.apple\.developer\.devicecheck\.appattest-environment' -string development "$OUT/entitlements.plist"
codesign --force --sign "$IDENTITY" --entitlements "$OUT/entitlements.plist" --timestamp=none "$APP"
codesign --verify --strict "$APP"
