#!/bin/bash
# Laboratório KMP (iOS): assina out/SentomaruKmpLab.app com um perfil de desenvolvimento JÁ existente do App ID br.com.ebees.sentomaru.lab (com App Attest)
# e instala em UM aparelho. Mesmo padrão do sdk/ios/Lab/EventLab/sign-install-event-lab.sh. Precisa do "sim" para o aparelho; instalar substitui o app com o mesmo bundle.
# usage: sign-install-kmp-lab.sh <profile.mobileprovision> <identidade codesign (sha1)> <udid do aparelho>
set -euo pipefail
cd "$(dirname "$0")"
PROFILE=$1; IDENTITY=$2; DEVICE=$3
APP=out/SentomaruKmpLab.app
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o out/entitlements.plist -
cp "$PROFILE" "$APP/embedded.mobileprovision"
codesign --force --sign "$IDENTITY" --entitlements out/entitlements.plist --timestamp=none "$APP"
codesign --verify --strict "$APP"
xcrun devicectl device install app --device "$DEVICE" "$APP"
