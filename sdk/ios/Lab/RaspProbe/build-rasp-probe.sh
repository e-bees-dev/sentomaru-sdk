#!/bin/bash
# Sonda do RASP iOS para o simulador: monta out/SentomaruRaspProbe.app com swiftc (sem projeto Xcode), como Lab/EventLab/build-event-lab.sh.
# Só simulador (arm64), assinatura ad hoc. Nada é instalado aqui.
set -euo pipefail
cd "$(dirname "$0")"
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
T=arm64-apple-ios15.0-simulator
SRC=../../Sources
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruRaspProbe.app"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
xcrun swiftc "${common[@]}" -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift -o "$OUT/sdk.o"
xcrun swiftc -sdk "$SDK" -target "$T" -O -swift-version 5 -I "$OUT/mods" -module-name SentomaruRaspProbe -wmo -c main.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$OUT/SentomaruRaspProbe.app/SentomaruRaspProbe" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication
cp Info.plist "$OUT/SentomaruRaspProbe.app/Info.plist"
codesign --force --sign - "$OUT/SentomaruRaspProbe.app"
echo "built $OUT/SentomaruRaspProbe.app (iphonesimulator, ad hoc)"
