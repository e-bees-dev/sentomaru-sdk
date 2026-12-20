#!/bin/bash
# #753 (w205): o laboratório de selados num aparelho iOS (build de laboratório, com o "sim" do dono para o aparelho). Mesmo app e
# mesma conferência do simulador (run-sealed-lab.sh, check-sealed-lab.py), compilado para iphoneos, selado ANTES da assinatura,
# assinado com um perfil de desenvolvimento JÁ existente que cubra br.com.ebees.sentomaru.sealedlab (explícito ou curinga) e
# instalado com devicectl. Só os comandos do plano: install, launch, copy from (o JSON que o próprio app grava em Documents)
# e uninstall, que roda sempre no fim. Nada de rede, servidor ou dado do aparelho; o resultado leva só o modelo e a versão do iOS.
# uso: run-sealed-lab-device.sh <perfil.mobileprovision> <identidade codesign (sha1)> <udid> [saída.json]
# O perfil e o certificado só são lidos por security/codesign (nunca impressos).
set -euo pipefail
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }   # paths are the caller's, read before the cd below
PROFILE=$(abs "$1"); IDENTITY=$2; DEVICE=$3
RESULT=${4:+$(abs "$4")}
cd "$(dirname "$0")"
HERE=$(pwd)
RESULT=${RESULT:-$HERE/out/sealed-lab-device-result.json}
BUNDLE_ID=br.com.ebees.sentomaru.sealedlab
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
T=arm64-apple-ios15.0
SRC=../../Sources
OUT=out/device; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruSealedLab.app"
APP=$OUT/SentomaruSealedLab.app
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
xcrun --sdk iphoneos swiftc "${common[@]}" -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun --sdk iphoneos swiftc "${common[@]}" -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift -o "$OUT/sdk.o"
xcrun --sdk iphoneos swiftc -sdk "$SDK" -target "$T" -O -swift-version 5 -I "$OUT/mods" -module-name SentomaruSealedLab -wmo -c main.swift -o "$OUT/app.o"
xcrun --sdk iphoneos swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$APP/SentomaruSealedLab" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication
cp Info.plist "$APP/Info.plist"
plutil -insert CFBundleSupportedPlatforms -json '["iPhoneOS"]' "$APP/Info.plist"

# The producer, where an Xcode Run Script phase would run it: bundle assembled, not yet signed.
(cd ../../../android && ./gradlew -q :protect:installDist)
CLI=../../../android/protect/build/install/sentomaru/bin/sentomaru
"$CLI" seal-ios --bundle "$APP" --source protected --assets assets/catalogo.json --strings assets/textos.json --json > "$OUT/seal-report.json"

# Entitlements from the profile itself; a wildcard App ID is narrowed to this bundle id.
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o "$OUT/entitlements.plist" -
appid=$(plutil -extract application-identifier raw "$OUT/entitlements.plist")
case "$appid" in
  *."$BUNDLE_ID") ;;
  *.\*) plutil -replace application-identifier -string "${appid%\*}$BUNDLE_ID" "$OUT/entitlements.plist" ;;
  *) echo "o perfil não cobre $BUNDLE_ID" >&2; exit 2 ;;
esac
cp "$PROFILE" "$APP/embedded.mobileprovision"
codesign --force --sign "$IDENTITY" --entitlements "$OUT/entitlements.plist" --timestamp=none "$APP"
codesign --verify --strict "$APP"

xcrun devicectl device info details --device "$DEVICE" --quiet --json-output "$OUT/device.json" >/dev/null
where=$(python3 - "$OUT/device.json" <<'PY2'
import json, sys
d = json.load(open(sys.argv[1]))["result"]
h, s = d["hardwareProperties"], d["deviceProperties"]
print("aparelho %s iOS %s (%s)" % (h.get("productType", "?"), s.get("osVersionNumber", "?"), s.get("osBuildUpdate", "?")))
PY2
)
rm -f "$OUT/device.json"

trap 'xcrun devicectl device uninstall app --device "$DEVICE" "$BUNDLE_ID" --quiet >/dev/null 2>&1 || true' EXIT
xcrun devicectl device install app --device "$DEVICE" "$APP" --quiet >/dev/null
xcrun devicectl device process launch --device "$DEVICE" --terminate-existing "$BUNDLE_ID" --quiet >/dev/null
got=0
for _ in $(seq 1 30); do
  sleep 1
  if xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer --domain-identifier "$BUNDLE_ID" \
       --source Documents/sealed-lab.json --destination "$OUT/app-output.json" --quiet >/dev/null 2>&1; then got=1; break; fi
done
((got)) || { echo "o app não gravou Documents/sealed-lab.json em 30 s" >&2; exit 1; }
python3 check-sealed-lab.py "$OUT/app-output.json" "$OUT/seal-report.json" protected/catalogo.json "$RESULT" "$where"
