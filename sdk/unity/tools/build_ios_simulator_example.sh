#!/usr/bin/env bash
# Exports the Unity iOS probe (sdk/unity/example/IosProbe) to an Xcode project and builds it for the iOS SIMULATOR with xcodebuild.
# No App ID, no provisioning profile, no -allowProvisioningUpdates: a simulator build is signed ad-hoc (CODE_SIGN_IDENTITY=-) and Xcode embeds the
# entitlements itself. Publishes and installs nothing.
#
#   bash sdk/unity/tools/build_ios_simulator_example.sh --unity 6000.3.28f1 --xcframework <SentomaruHybridCore.xcframework> --out <dir>
#
# --xcframework  from `bash sdk/unity/tools/build_xcframework.sh --with-simulator --out <d>` (it needs the ios-arm64-simulator slice)
# Prints the path of the .app. Run it: xcrun simctl install booted <app>; xcrun simctl launch --console booted <bundle id>.
# Needs: macOS, Xcode, the Unity Editor of --unity with the iOS module, python3. Unity 2022.3 does not run on iOS 27 (UIScene): use 6000.3.
set -euo pipefail
unity_version="6000.3.28f1"; xcf=""; out=""; appid="br.com.ebees.sentomaru.ios.unity"
while [ $# -gt 0 ]; do
  case "$1" in
    --unity) unity_version="$2"; shift 2;;
    --xcframework) xcf="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    --app-id) appid="$2"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ -n "$out" ] && [ -n "$xcf" ] || { echo "--out and --xcframework are required" >&2; exit 2; }
[ -d "$xcf/ios-arm64-simulator" ] || { echo "the xcframework has no ios-arm64-simulator slice (build_xcframework.sh --with-simulator)" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../../.." && pwd)"
editor="/Applications/Unity/Hub/Editor/${unity_version}/Unity.app/Contents/MacOS/Unity"
[ -x "$editor" ] || { echo "Unity ${unity_version} not found at ${editor}" >&2; exit 2; }
mkdir -p "$out"; out="$(cd "$out" && pwd)"
project="$out/project"
rm -rf "${project:?}" "$out/xcode" "$out/derived"
mkdir -p "$project/Packages" "$project/ProjectSettings" "$project/Assets/Editor"
python3 "$root/sdk/unity/tools/package_unity.py" --out "$out/pkg" --ios-xcframework "$xcf" >/dev/null
tgz="$(ls "$out"/pkg/com.ebees.sentomaru.unity-*.tgz)"
cat > "$project/Packages/manifest.json" <<JSON
{
  "dependencies": {
    "com.ebees.sentomaru.unity": "file:${tgz}",
    "com.unity.modules.unitywebrequest": "1.0.0",
    "com.unity.modules.imgui": "1.0.0",
    "com.unity.modules.jsonserialize": "1.0.0"
  }
}
JSON
printf 'm_EditorVersion: %s\n' "$unity_version" > "$project/ProjectSettings/ProjectVersion.txt"
cp "$root/sdk/unity/example/IosProbe/SentomaruIosProbe.cs" "$project/Assets/"
cp "$root/sdk/unity/example/Editor/SentomaruExampleBuild.cs" "$project/Assets/Editor/"
# the Editor class refers to the Smoke sample and the Android player types only inside methods this build does not call, but it must compile
cp "$root/sdk/unity/package/com.ebees.sentomaru.unity/Samples~/Minimal/SentomaruSmoke.cs" "$project/Assets/"
SENTOMARU_EXAMPLE_XCODE="$out/xcode" SENTOMARU_EXAMPLE_APPID="$appid" \
  "$editor" -batchmode -nographics -projectPath "$project" -buildTarget iOS -executeMethod SentomaruExampleBuild.IosSimulator -logFile "$out/unity-build.log"
xcodebuild -project "$out/xcode/Unity-iPhone.xcodeproj" -scheme Unity-iPhone -configuration Debug -sdk iphonesimulator -arch arm64 \
  -derivedDataPath "$out/derived" CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO > "$out/xcodebuild.log" 2>&1 || { tail -30 "$out/xcodebuild.log" >&2; exit 1; }
ls -d "$out"/derived/Build/Products/Debug-iphonesimulator/*.app
