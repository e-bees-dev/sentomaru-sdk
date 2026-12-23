#!/bin/bash
# App de ataque do RASP iOS para o simulador: monta out/SentomaruRaspAttack.app com swiftc (sem projeto Xcode), como Lab/EventLab/build-event-lab.sh.
# Só simulador (arm64), assinatura ad hoc. Nada é instalado aqui.
set -euo pipefail
cd "$(dirname "$0")"
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
T=arm64-apple-ios15.0-simulator
SRC=../../Sources
# w226-7: the pinning of the hybrid bridges (SentomaruPinnedURLProtocol), compiled into the lab app from its own sources.
HYBRID=../../../ios-hybrid-core/Sources/SentomaruHybridCore
OUT=out; rm -rf "$OUT"; mkdir -p "$OUT/mods" "$OUT/SentomaruRaspAttack.app"
common=(-sdk "$SDK" -target "$T" -O -swift-version 5 -parse-as-library)
xcrun swiftc "${common[@]}" -module-name SentomaruCore -emit-module -emit-module-path "$OUT/mods/SentomaruCore.swiftmodule" -wmo -c "$SRC"/SentomaruCore/*.swift -o "$OUT/core.o"
xcrun swiftc "${common[@]}" -I "$OUT/mods" -module-name Sentomaru -emit-module -emit-module-path "$OUT/mods/Sentomaru.swiftmodule" -wmo -c "$SRC"/Sentomaru/*.swift "$SRC"/Sentomaru/Pinning/*.swift -o "$OUT/sdk.o"
xcrun swiftc -sdk "$SDK" -target "$T" -O -swift-version 5 -I "$OUT/mods" -module-name SentomaruRaspAttack -wmo -c main.swift "$HYBRID"/Pinning/*.swift -o "$OUT/app.o"
xcrun swiftc -sdk "$SDK" -target "$T" "$OUT/core.o" "$OUT/sdk.o" "$OUT/app.o" -o "$OUT/SentomaruRaspAttack.app/SentomaruRaspAttack" \
  -framework UIKit -framework Foundation -framework Security -framework DeviceCheck -framework CryptoKit -framework CoreTelephony -framework CallKit -framework LocalAuthentication
cp Info.plist "$OUT/SentomaruRaspAttack.app/Info.plist"
codesign --force --sign - "$OUT/SentomaruRaspAttack.app"
# Biblioteca inerte para o cenário dyld_injection (DYLD_INSERT_LIBRARIES): sem símbolo útil, sem efeito ao carregar.
xcrun --sdk iphonesimulator clang -dynamiclib -target "$T" -isysroot "$SDK" -O1 inert.c -install_name @rpath/libsentomaru-inert.dylib -o "$OUT/libsentomaru-inert.dylib"
codesign --force --sign - "$OUT/libsentomaru-inert.dylib"
echo "built $OUT/SentomaruRaspAttack.app (iphonesimulator, ad hoc)"
