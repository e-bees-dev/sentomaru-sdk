#!/usr/bin/env bash
# Runs the package's EditMode and PlayMode tests in a real Unity Editor, headless, in a throwaway project built from the package tarball.
# Publishes and installs nothing; needs an installed Editor (no Android/iOS module needed).
#
#   bash sdk/unity/tools/run_editor_tests.sh --unity 2022.3.62f3 --out <dir>
#
# Prints "<version> <mode>: total=N passed=N failed=N" per mode and exits 1 if anything failed or no result was written.
# The three samples are copied into Assets/ so the run also proves they compile (they are not executed).
set -euo pipefail
unity_version="2022.3.62f3"; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --unity) unity_version="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ -n "$out" ] || { echo "--out is required" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../../.." && pwd)"
editor="/Applications/Unity/Hub/Editor/${unity_version}/Unity.app/Contents/MacOS/Unity"
[ -x "$editor" ] || { echo "Unity ${unity_version} not found at ${editor}" >&2; exit 2; }
mkdir -p "$out"; out="$(cd "$out" && pwd)"
project="$out/project"
rm -rf "${project:?}" "${out:?}/pkg"
mkdir -p "$project/Packages" "$project/ProjectSettings" "$project/Assets/Samples"
python3 "$root/sdk/unity/tools/package_unity.py" --out "$out/pkg" >/dev/null
tgz="$(ls "$out"/pkg/com.ebees.sentomaru.unity-*.tgz)"
case "$unity_version" in 2022.*) framework="1.4.6";; *) framework="1.6.0";; esac
cat > "$project/Packages/manifest.json" <<JSON
{
  "dependencies": {
    "com.ebees.sentomaru.unity": "file:${tgz}",
    "com.unity.test-framework": "${framework}",
    "com.unity.modules.androidjni": "1.0.0",
    "com.unity.modules.unitywebrequest": "1.0.0",
    "com.unity.modules.imgui": "1.0.0",
    "com.unity.modules.ui": "1.0.0"
  },
  "testables": ["com.ebees.sentomaru.unity"]
}
JSON
printf 'm_EditorVersion: %s\n' "$unity_version" > "$project/ProjectSettings/ProjectVersion.txt"
samples="$root/sdk/unity/package/com.ebees.sentomaru.unity/Samples~"
cp -R "$samples/Minimal" "$samples/EventLab" "$samples/Integration" "$project/Assets/Samples/"
status=0
for mode in EditMode PlayMode; do
  result="$out/result-${unity_version}-${mode}.xml"
  rm -f "$result"
  "$editor" -batchmode -nographics -projectPath "$project" -runTests -testPlatform "$mode" -testResults "$result" -logFile "$out/unity-${unity_version}-${mode}.log" || true
  if [ ! -f "$result" ]; then echo "${unity_version} ${mode}: no result (see $out/unity-${unity_version}-${mode}.log)"; status=1; continue; fi
  line="$(grep -o -m1 'total="[0-9]*" passed="[0-9]*" failed="[0-9]*"' "$result" | tr -d '"')"
  echo "${unity_version} ${mode}: ${line}"
  case "$line" in *"failed=0") ;; *) status=1;; esac
done
exit "$status"
