#!/usr/bin/env bash
# C2 proof, opt-in (JDK 21, ANDROID_HOME, network for npm and Gradle): a FRESH Capacitor 7 app (`npx cap add android`) plus this plugin,
# `cap sync` and `assembleDebug`, with no lab script. The two edits a plain app needs are the app's own (documented in README.md):
# variables.gradle (minSdk 28, compileSdk 36) and allowBackup=false in its manifest (the SDK manifest says false). The plugin refuses early,
# naming each missing field, and this script checks those refusals before applying the edits.
#   scripts/check-plain-app.sh            expects BUILD SUCCESSFUL for assembleDebug AND assembleRelease (R8, minifyEnabled true, signed with a
#                                         throwaway key made here), with two more common plugins in the app (@capacitor/preferences,
#                                         @capacitor/device); checks that R8 kept the three plugin classes (mapping.txt). GRADLE_DIST_URL
#                                         overrides the wrapper's distributionUrl (e.g. .../gradle-9.8.1-bin.zip) for the release build; the
#                                         Gradle version reported is read from `./gradlew --version` in the app, never from the PATH.
#   scripts/check-plain-app.sh --legacy   restores the old `plugins { ... version ... }` module and expects the C2 failure
# Also checks C3 (TypeScript/Vite resolution of @capacitor/core through the npm link) unless --legacy.
# Needs the SDK Maven repo: (cd ../android && ./gradlew publishAllPublicationsToLocalRepoRepository), or SENTOMARU_SDK_REPO.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/cap-plain-app.XXXXXX")"
legacy=0; [[ "${1:-}" == "--legacy" ]] && legacy=1
backup=""
cleanup() {
  if [[ -n "$backup" ]]; then mv "$backup" "$here/android/build.gradle"; rm -f "$here/android/build.gradle.kts"; fi
  rm -rf "$work"
}
trap cleanup EXIT
if [[ $legacy == 1 ]]; then
  backup="$(mktemp)"; cp "$here/android/build.gradle" "$backup"; rm -f "$here/android/build.gradle"
  cat > "$here/android/build.gradle.kts" <<'KTS'
plugins {
    id("com.android.library") version "8.11.1"
    id("org.jetbrains.kotlin.android") version "2.2.20"
}
android { namespace = "br.com.ebees.sentomaru.capacitor"; compileSdk = 36 }
KTS
fi
cd "$work"
npm init -y >/dev/null
npm i @capacitor/core@7 @capacitor/cli@7 @capacitor/android@7 >/dev/null
npx cap init "Plain App" br.com.acme.plain --web-dir www >/dev/null
mkdir www && echo '<html><body>x</body></html>' > www/index.html
npx cap add android >/dev/null
npm i "$here" >/dev/null
# Two more common plugins next to the Sentomaru one: their native code goes through the same cap sync, R8 and manifest merge.
npm i @capacitor/preferences@7 @capacitor/device@7 >/dev/null
npx cap sync android
# C3: the facade is TypeScript linked by `npm i <path>` (a symlink): tsc and Vite resolve `@capacitor/core` from the REAL path of the plugin and
# miss the app's copy (TS2307) unless the app sets preserveSymlinks. Both halves are checked: it fails without, it passes with.
if [[ $legacy == 0 ]]; then
  npm i typescript@5.7.2 vite@6.0.7 >/dev/null
  mkdir src && printf "import { Sentomaru } from '@ebees/sentomaru-capacitor';\nconsole.log(typeof Sentomaru.initialize);\n" > src/main.ts
  printf '{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"Bundler","strict":true,"noEmit":true,"allowImportingTsExtensions":true,"skipLibCheck":true,"lib":["ES2022","DOM"]},"include":["src"]}' > tsconfig.json
  if npx tsc --noEmit -p . > "$work/tsc.log" 2>&1; then echo "unexpected: tsc passed without preserveSymlinks"; exit 1; fi
  grep -q "TS2307" "$work/tsc.log" || { cat "$work/tsc.log"; exit 1; }
  printf '{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"Bundler","strict":true,"noEmit":true,"allowImportingTsExtensions":true,"skipLibCheck":true,"preserveSymlinks":true,"lib":["ES2022","DOM"]},"include":["src"]}' > tsconfig.json
  npx tsc --noEmit -p . || { echo "tsc failed even with preserveSymlinks"; exit 1; }
  printf "import { defineConfig } from 'vite';\nexport default defineConfig({ base: './', resolve: { preserveSymlinks: true } });\n" > vite.config.ts
  printf '<html><body><script type="module" src="/src/main.ts"></script></body></html>' > index.html
  npx vite build >/dev/null || { echo "vite build failed with preserveSymlinks"; exit 1; }
  echo "typescript: TS2307 without preserveSymlinks, tsc and vite green with it"
fi
cd android
# The early refusal (each field named with its expected value) on the app as `cap add android` made it, then with one edit missing at a time.
if [[ $legacy == 0 ]]; then
  expect_refusal() { # <label> <expected text>...
    local label="$1"; shift
    if ./gradlew assembleDebug > "$work/refuse.log" 2>&1; then echo "unexpected: $label built"; exit 1; fi
    for want in "$@"; do grep -qF "$want" "$work/refuse.log" || { echo "$label: message lacks: $want"; tail -15 "$work/refuse.log"; exit 1; }; done
    echo "refusal ok: $label"
  }
  expect_refusal "fresh app" "compileSdk is 35, Sentomaru needs 36: set compileSdkVersion = 36 in android/variables.gradle" \
    "minSdk is 23, Sentomaru needs 28: set minSdkVersion = 28 in android/variables.gradle" 'android:allowBackup is "true"'
  sed -i.bak -E 's/minSdkVersion = [0-9]+/minSdkVersion = 28/; s/compileSdkVersion = [0-9]+/compileSdkVersion = 36/' variables.gradle
  expect_refusal "only allowBackup missing" 'set android:allowBackup="false" on <application>'
  sed -i.bak 's/android:allowBackup="true"/android:allowBackup="false"/' app/src/main/AndroidManifest.xml
  sed -i.bak -E 's/minSdkVersion = [0-9]+/minSdkVersion = 23/' variables.gradle
  expect_refusal "only minSdk missing" "minSdk is 23, Sentomaru needs 28: set minSdkVersion = 28 in android/variables.gradle"
fi
sed -i.bak -E 's/minSdkVersion = [0-9]+/minSdkVersion = 28/; s/compileSdkVersion = [0-9]+/compileSdkVersion = 36/' variables.gradle
sed -i.bak 's/android:allowBackup="true"/android:allowBackup="false"/' app/src/main/AndroidManifest.xml
if ./gradlew assembleDebug > "$work/gradle.log" 2>&1; then result=success; else result=failure; fi
echo "assembleDebug: $result"
if [[ $legacy == 1 ]]; then
  grep -q "already on the classpath with an unknown version" "$work/gradle.log" && { echo "C2 reproduced (expected with --legacy)"; exit 0; }
  echo "unexpected: legacy module did not fail with the C2 message"; tail -20 "$work/gradle.log"; exit 1
fi
[[ $result == success ]] || { tail -30 "$work/gradle.log"; exit 1; }

# Release path: R8 on, signed with a throwaway key (the app's own release key is never needed for this check).
if [[ -n "${GRADLE_DIST_URL:-}" ]]; then sed -i.bak "s#^distributionUrl=.*#distributionUrl=$GRADLE_DIST_URL#" gradle/wrapper/gradle-wrapper.properties; fi
keytool -genkeypair -keystore "$work/release.jks" -storepass changeit -keypass changeit -alias k -keyalg RSA -keysize 2048 -validity 2 -dname "CN=check" >/dev/null 2>&1
python3 - "$work/release.jks" <<'PYEDIT'
import sys
p = 'app/build.gradle'; s = open(p).read()
old = "    buildTypes {\n        release {\n            minifyEnabled false"
assert old in s, "the template's release block changed"
s = s.replace(old, "    signingConfigs { chk { storeFile file('%s'); storePassword 'changeit'; keyAlias 'k'; keyPassword 'changeit' } }\n    buildTypes {\n        release {\n            signingConfig signingConfigs.chk\n            minifyEnabled true" % sys.argv[1], 1)
open(p, 'w').write(s)
PYEDIT
./gradlew assembleRelease --console=plain > "$work/release.log" 2>&1 || { tail -30 "$work/release.log"; echo "assembleRelease failed"; exit 1; }
grep -q "minifyReleaseWithR8" "$work/release.log" || { echo "R8 did not run"; exit 1; }
apk="app/build/outputs/apk/release/app-release.apk"; [[ -f "$apk" ]] || { echo "no release apk"; exit 1; }
for cls in br.com.ebees.sentomaru.capacitor.SentomaruPlugin com.capacitorjs.plugins.preferences.PreferencesPlugin com.capacitorjs.plugins.device.DevicePlugin; do
  esc="${cls//./\\.}"
  grep -qE "^${esc} -> ${esc}:" app/build/outputs/mapping/release/mapping.txt || { echo "R8 renamed or removed $cls"; exit 1; }
done
gradle_used="$(./gradlew --version 2>&1 | awk '/^Gradle /{print $2; exit}')"
echo "assembleRelease: success with Gradle $gradle_used (the app's wrapper), R8 kept the 3 plugin classes, apk $(wc -c < "$apk") bytes"
