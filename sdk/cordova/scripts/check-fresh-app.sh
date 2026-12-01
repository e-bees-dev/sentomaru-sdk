#!/usr/bin/env bash
# Opt-in proof (not part of `npm test`): a FRESH `cordova create` app plus this plugin, with only what README.md says.
# Needs the Cordova CLI 13, JDK 21, ANDROID_HOME, a `gradle` on PATH (only to make the wrapper; cordova-android 13 then builds with the wrapper's Gradle 8.7), and the SDK Maven repository
# (cd sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository). Checks, in order:
#   1. no SENTOMARU_SDK_REPO            -> the build stops with "the repository is not set"
#   2. SENTOMARU_SDK_REPO = empty dir   -> the build stops with "not found in <dir>"
#   3. SENTOMARU_SDK_REPO right         -> assembleDebug builds an APK
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
repo="${SENTOMARU_SDK_REPO:-$here/../android/build/repo}"
work="$(mktemp -d "${TMPDIR:-/tmp}/sentomaru-cordova-fresh.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cd "$work"
cordova create app br.com.acme.fresh Fresh >/dev/null
cd app
python3 - <<'PY'
p = 'config.xml'; s = open(p).read()
s = s.replace('</widget>', '''<platform name="android">
<preference name="android-minSdkVersion" value="28" />
<preference name="android-targetSdkVersion" value="36" />
<preference name="GradlePluginKotlinEnabled" value="true" />
<preference name="GradlePluginKotlinVersion" value="2.2.10" />
</platform></widget>''')
open(p, 'w').write(s)
PY
cordova platform add android@13 >/dev/null
cordova plugin add "$here" >/dev/null
expect_fail() { # <label> <needle> <env...>
  local label="$1" needle="$2"; shift 2
  if out="$(env "$@" cordova build android --debug 2>&1)"; then echo "FAIL $label: the build passed"; exit 1; fi
  grep -q "$needle" <<<"$out" || { echo "FAIL $label: message without '$needle'"; echo "$out" | tail -15; exit 1; }
  echo "ok   $label"
}
mkdir -p "$work/empty"
expect_fail "unset repository" "the repository is not set" -u SENTOMARU_SDK_REPO
expect_fail "empty repository" "not found in" "SENTOMARU_SDK_REPO=$work/empty"
SENTOMARU_SDK_REPO="$repo" cordova build android --debug >/dev/null 2>&1 || { echo "FAIL build with the repository"; exit 1; }
test -f platforms/android/app/build/outputs/apk/debug/app-debug.apk && echo "ok   APK built from README-only config"
