#!/bin/bash
# Laboratório de eventos (iOS): assina out/SentomaruEventLab.app com um perfil de desenvolvimento JÁ existente do App ID
# br.com.ebees.sentomaru.lab (com App Attest) e instala em UM aparelho. Precisa do "sim" do dono para o aparelho.
# usage: sign-install-event-lab.sh <profile.mobileprovision> <identidade codesign (sha1)> <udid do aparelho>
# O perfil e o certificado só são lidos por security/codesign (nunca impressos); as permissões são as do próprio perfil.
set -euo pipefail
cd "$(dirname "$0")"
PROFILE=$1; IDENTITY=$2; DEVICE=$3
APP=out/SentomaruEventLab.app
security cms -D -i "$PROFILE" | plutil -extract Entitlements xml1 -o out/entitlements.plist -
cp "$PROFILE" "$APP/embedded.mobileprovision"
codesign --force --sign "$IDENTITY" --entitlements out/entitlements.plist --timestamp=none "$APP"
codesign --verify --strict "$APP"
xcrun devicectl device install app --device "$DEVICE" "$APP"
