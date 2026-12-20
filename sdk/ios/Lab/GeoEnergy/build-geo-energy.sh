#!/bin/bash
# Monta e assina out/SentomaruGeoEnergy.app com um perfil de desenvolvimento JÁ existente do App ID br.com.ebees.sentomaru.lab.
# Não instala: instalar precisa do "sim" do dono para o aparelho.
# usage: build-geo-energy.sh <profile.mobileprovision> <identidade codesign (sha1)>
set -euo pipefail
PROFILE=$1; IDENTITY=$2
cd "$(dirname "$0")"
SDK=$(xcrun --sdk iphoneos --show-sdk-path); T=arm64-apple-ios15.0; SRC=../../Sources
OUT=out; APP=$OUT/SentomaruGeoEnergy.app; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$APP"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5)
xcrun swiftc "${common[@]}" -parse-as-library -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -parse-as-library -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift -o "$OUT/sdk.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name SentomaruGeoEnergy -wmo -c main.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$APP/SentomaruGeoEnergy" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication -framework CoreLocation
cp Info.plist "$APP/Info.plist"; cp "$PROFILE" "$APP/embedded.mobileprovision"
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o "$OUT/entitlements.plist" -
codesign --force --sign "$IDENTITY" --entitlements "$OUT/entitlements.plist" --timestamp=none "$APP"
codesign --verify --strict "$APP"
