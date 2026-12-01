#!/bin/bash
# Build de DISPOSITIVO sem assinar do laboratorio Capacitor (como o Flutter faz com `build ios --no-codesign`): nao instala, nao assina,
# nao roda. A prova no iPhone (assinatura com perfil de desenvolvimento, App Attest) e do dono. Precisa de Xcode, CocoaPods e Node 22+.
# usage: scripts/build-ios.sh [pasta-de-saida]     (padrao: ios/build)
set -euo pipefail
cd "$(dirname "$0")/.."
export LANG=en_US.UTF-8
OUT=${1:-ios/build}
[ -f public/lab-config.json ] || { echo "falta public/lab-config.json (copie de lab-config.example.json e preencha)"; exit 1; }
npm ci --no-audit --no-fund
npx vite build
[ -d ios ] || npx cap add ios
# Antes do sync: o `cap sync` roda `pod install`, que falha com o Podfile gerado (piso 14, sem os pods do SDK). O prepare e idempotente.
node scripts/prepare-ios.mjs
npx cap sync ios
node scripts/prepare-ios.mjs
(cd ios/App && pod install)
cd ios/App
xcodebuild -workspace App.xcworkspace -scheme App -configuration Debug -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath "../../$OUT" CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY= build
echo "App sem assinatura: $OUT/Build/Products/Debug-iphoneos/App.app"
