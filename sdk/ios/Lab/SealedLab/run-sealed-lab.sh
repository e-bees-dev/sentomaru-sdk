#!/bin/bash
# #753 (w205): laboratório de assets selados no iOS, só simulador. Monta out/SentomaruSealedLab.app com swiftc (sem projeto
# Xcode, como RaspProbe), sela protected/ com a CLI (`sentomaru seal-ios`, montada por `gradlew :protect:installDist`) ANTES da
# assinatura ad hoc, instala num simulador criado aqui (runtime iOS 27.1 fixado em ops/macos), abre o app, lê
# Documents/sealed-lab.json e confere o resultado. Apaga o simulador no fim. Nada vai a aparelho, rede ou servidor.
# Uso: sdk/ios/Lab/SealedLab/run-sealed-lab.sh [saída.json]   (ANDROID_HOME e JDK para a CLI; Xcode com o runtime 27.1)
set -euo pipefail
cd "$(dirname "$0")"
HERE=$(pwd)
RESULT=${1:-$HERE/out/sealed-lab-result.json}
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
T=arm64-apple-ios15.0-simulator
SRC=../../Sources
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruSealedLab.app"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
xcrun swiftc "${common[@]}" -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift -o "$OUT/sdk.o"
xcrun swiftc -sdk "$SDK" -target "$T" -O -swift-version 5 -I "$OUT/mods" -module-name SentomaruSealedLab -wmo -c main.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$OUT/SentomaruSealedLab.app/SentomaruSealedLab" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication
cp Info.plist "$OUT/SentomaruSealedLab.app/Info.plist"

# The producer, in the place an Xcode Run Script phase would run it: after the bundle is assembled, before it is signed.
(cd ../../../android && ./gradlew -q :protect:installDist)
CLI=../../../android/protect/build/install/sentomaru/bin/sentomaru
"$CLI" seal-ios --bundle "$OUT/SentomaruSealedLab.app" --source protected --assets assets/catalogo.json \
  --strings assets/textos.json --json > "$OUT/seal-report.json"
codesign --force --sign - "$OUT/SentomaruSealedLab.app"

runtime=com.apple.CoreSimulator.SimRuntime.iOS-27-1
udid=$(xcrun simctl create "sentomaru-sealed-lab-$$" "iPhone Duo" "$runtime")
trap 'xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true; xcrun simctl delete "$udid" >/dev/null 2>&1 || true' EXIT
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b >/dev/null
xcrun simctl install "$udid" "$OUT/SentomaruSealedLab.app"
xcrun simctl launch "$udid" br.com.ebees.sentomaru.sealedlab >/dev/null
data=$(xcrun simctl get_app_container "$udid" br.com.ebees.sentomaru.sealedlab data)
for _ in $(seq 1 100); do [ -f "$data/Documents/sealed-lab.json" ] && break; sleep 0.2; done
cp "$data/Documents/sealed-lab.json" "$OUT/app-output.json"
python3 check-sealed-lab.py "$OUT/app-output.json" "$OUT/seal-report.json" protected/catalogo.json "$RESULT" \
  "$(xcrun simctl list runtimes | grep -F 'iOS 27.1' | head -1)"
