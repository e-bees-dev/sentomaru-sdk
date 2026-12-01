#!/bin/bash
# Janela do iPhone (lab Capacitor): assina o App.app SEM assinatura que o build-ios.sh gerou, com um perfil de desenvolvimento JA existente
# do App ID do bundle do app (padrao br.com.ebees.sentomaru.lab.capacitor, B6; App Attest habilitado; nao cria App ID nem usa -allowProvisioningUpdates), e instala em UM aparelho.
# Roda o DONO: o perfil e o certificado so sao lidos por security/codesign e nunca impressos. Nao e chamado por nenhum teste.
# usage: scripts/sign-install-ios.sh <perfil.mobileprovision> <identidade codesign (sha1)> <udid> [pasta-do-build]   (padrao: ios/build)
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=$1; IDENTITY=$2; DEVICE=$3; OUT=${4:-ios/build}
APP="$OUT/Build/Products/Debug-iphoneos/App.app"
[ -d "$APP" ] || { echo "nao achei $APP: rode scripts/build-ios.sh antes"; exit 1; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o "$WORK/entitlements.plist" -
cp "$PROFILE" "$APP/embedded.mobileprovision"
for fw in "$APP"/Frameworks/*.framework; do codesign --force --sign "$IDENTITY" --timestamp=none "$fw"; done
# Xcode 27 (build Debug) poe App.debug.dylib e __preview.dylib ao lado do executavel: sem assinatura o dyld aborta ("missing code signature")
for lib in "$APP"/*.dylib; do [ -e "$lib" ] && codesign --force --sign "$IDENTITY" --timestamp=none "$lib"; done
codesign --force --sign "$IDENTITY" --entitlements "$WORK/entitlements.plist" --timestamp=none "$APP"
codesign --verify --strict "$APP"
xcrun devicectl device install app --device "$DEVICE" "$APP"
echo "instalado; abra o app ou dispare: xcrun devicectl device process launch --device $DEVICE --payload-url 'sentomarulab://lab?mode=auto' $(defaults read "$APP/Info" CFBundleIdentifier)"
