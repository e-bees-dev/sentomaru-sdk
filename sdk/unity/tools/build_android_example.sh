#!/usr/bin/env bash
# Builds the copyable Unity example (sdk/unity/example) into a DEBUG APK, headless, from the package tarball. Publishes and installs nothing.
#
#   bash sdk/unity/tools/build_android_example.sh --unity 6000.3.28f1 --android-libs <dir> --out <dir>
#
# --android-libs  a directory with sentomaru-unity.aar and its dependencies (gradle-8.14 -q assembleRelease collectUnityLibs in
#                 sdk/unity/android writes build/unity-plugins). Omit it for a package-only build (the Editor compiles, the APK has no native
#                 bridge: the smoke then reports ChannelError on the device).
#   --release     a non-development (release) APK, still signed with Unity's debug key unless you configure one.
#   --rasp-probe  build the RASP probe (example/RaspProbe, run by verification/run_d05d_emulator.py --app unity); use --app-id br.com.ebees.sentomaru.rasp.unity
#   --lab         build the EventLab sample (HML) instead of the smoke; --app-id <id> sets the Android application id.
# Needs: the Unity Editor of --unity with the Android module (external JDK 17, SDK and NDK r27c configured in its preferences), python3.
set -euo pipefail
unity_version="6000.3.28f1"; libs=""; out=""; lab=0; appid=""; release=0; rasp=0
while [ $# -gt 0 ]; do
  case "$1" in
    --unity) unity_version="$2"; shift 2;;
    --android-libs) libs="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    --lab) lab=1; shift;;
    --release) release=1; shift;;
    --rasp-probe) rasp=1; shift;;
    --app-id) appid="$2"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ -n "$out" ] || { echo "--out is required" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../../.." && pwd)"
editor="/Applications/Unity/Hub/Editor/${unity_version}/Unity.app/Contents/MacOS/Unity"
[ -x "$editor" ] || { echo "Unity ${unity_version} not found at ${editor}" >&2; exit 2; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"
project="$out/project"
rm -rf "${project:?}"
mkdir -p "$project/Packages" "$project/ProjectSettings" "$project/Assets/Editor"
args=(--out "$out/pkg")
[ -n "$libs" ] && args+=(--android-libs "$libs" --check-inputs)
python3 "$root/sdk/unity/tools/package_unity.py" "${args[@]}" >/dev/null
tgz="$(ls "$out"/pkg/com.ebees.sentomaru.unity-*.tgz)"
cat > "$project/Packages/manifest.json" <<JSON
{
  "dependencies": {
    "com.ebees.sentomaru.unity": "file:${tgz}",
    "com.unity.modules.androidjni": "1.0.0",
    "com.unity.modules.unitywebrequest": "1.0.0",
    "com.unity.modules.imgui": "1.0.0",
    "com.unity.modules.jsonserialize": "1.0.0"
  }
}
JSON
printf 'm_EditorVersion: %s\n' "$unity_version" > "$project/ProjectSettings/ProjectVersion.txt"
cp "$root/sdk/unity/package/com.ebees.sentomaru.unity/Samples~/Minimal/SentomaruSmoke.cs" "$project/Assets/"
if [ "$lab" = 1 ]; then   # EventLab sample (HML only); lab-config.json is pushed to the device by run_lab_on_device.sh, never baked in
  cp -R "$root/sdk/unity/package/com.ebees.sentomaru.unity/Samples~/EventLab/." "$project/Assets/"
  export SENTOMARU_EXAMPLE_SCENE=lab
fi
if [ "$rasp" = 1 ]; then   # RASP probe (emulator lab only): no network, no enrollment
  cp "$root/sdk/unity/example/RaspProbe/SentomaruRaspProbe.cs" "$project/Assets/"
  export SENTOMARU_EXAMPLE_SCENE=rasp
  export SENTOMARU_EXAMPLE_X86_64=1   # the emulator lab runs x86_64; arm64-only 6000.3 dies with SIGILL there
fi
[ -n "$appid" ] && export SENTOMARU_EXAMPLE_APPID="$appid"
[ "$release" = 1 ] && export SENTOMARU_EXAMPLE_RELEASE=1
cp "$root/sdk/unity/example/Editor/SentomaruExampleBuild.cs" "$project/Assets/Editor/"
SENTOMARU_EXAMPLE_APK="$out/sentomaru-example-debug.apk" \
  "$editor" -batchmode -nographics -projectPath "$project" -buildTarget Android -executeMethod SentomaruExampleBuild.AndroidDebug -logFile "$out/unity-build.log"
echo "$out/sentomaru-example-debug.apk"
