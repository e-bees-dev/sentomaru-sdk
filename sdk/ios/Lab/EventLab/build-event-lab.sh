#!/bin/bash
# Laboratório de eventos (iOS nativo): monta out/SentomaruEventLab.app com swiftc (sem projeto Xcode), como Lab/build-lab.sh.
# Assinar e instalar são passos à parte (sign-install-event-lab.sh) e precisam do "sim" do dono para o aparelho.
# usage: build-event-lab.sh [iphoneos|iphonesimulator]   (padrão: iphoneos; o simulador só prova que compila)
set -euo pipefail
cd "$(dirname "$0")"
PLAT=${1:-iphoneos}
SDK=$(xcrun --sdk "$PLAT" --show-sdk-path)
case "$PLAT" in iphoneos) T=arm64-apple-ios15.0 ;; iphonesimulator) T=arm64-apple-ios15.0-simulator ;; *) echo "plataforma inválida" >&2; exit 2 ;; esac
SRC=../../Sources
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruEventLab.app"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
xcrun swiftc "${common[@]}" -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift "$SRC"/Sentomaru/Pinning/*.swift -o "$OUT/sdk.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name EventLabKit -emit-module -emit-module-path "$OUT/mods/EventLabKit.swiftmodule" -wmo -c Sources/EventLabKit/*.swift -o "$OUT/kit.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name SentomaruEventLab -wmo -c App/*.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/kit.o" "$OUT/app.o" -o "$OUT/SentomaruEventLab.app/SentomaruEventLab" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication -framework CoreLocation
cp Info.plist "$OUT/SentomaruEventLab.app/Info.plist"
cp Resources/sentomaru-logo.png "$OUT/SentomaruEventLab.app/sentomaru-logo.png"
# Configuração local (ignorada pelo Git): vai no pacote só se existir.
[ -f lab-config.json ] && cp lab-config.json "$OUT/SentomaruEventLab.app/lab-config.json" || true
# IPA sem assinatura (só para aparelho de laboratório com TrollStore, que instala sem assinatura): nada é assinado nem instalado aqui.
if [ "$PLAT" = iphoneos ]; then
  rm -rf "$OUT/ipa" && mkdir -p "$OUT/ipa/Payload" && cp -R "$OUT/SentomaruEventLab.app" "$OUT/ipa/Payload/" && (cd "$OUT/ipa" && zip -qr ../SentomaruEventLab.ipa Payload)
  echo "built $OUT/SentomaruEventLab.ipa (sem assinatura)"
fi
echo "built $OUT/SentomaruEventLab.app ($PLAT, sem assinatura)"
