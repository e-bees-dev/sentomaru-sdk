#!/usr/bin/env bash
# Installs the EventLab APK on ONE attached Android device, runs it against the HML lab scope, saves the result, and uninstalls it.
#
#   bash sdk/unity/tools/run_lab_on_device.sh --apk <apk> --app-id <id> --out <dir> [--adb <path>] [--serial <serial>] [--mode labauto|labpolicy] [--signer-digest <sha256> | --apksigner <path>] [--keep]
#
# The lab-config.json is generated here (HML lab-android scope, public URLs only, no credential) and pushed to the app's files dir;
# it is never baked into the APK or committed. HML only. The log keeps method names and outcomes (the lab never prints a signal value,
# session id, key or token); this script also drops every line that is not from Unity or the lab before saving.
# Removes only --app-id at the end (unless --keep). Run it only on your turn of the shared-device queue.
set -euo pipefail
apk=""; appid=""; out=""; adb="adb"; serial=""; mode="labauto"; keep=0; digest=""; apksigner=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apk) apk="$2"; shift 2;;
    --app-id) appid="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    --adb) adb="$2"; shift 2;;
    --serial) serial="$2"; shift 2;;
    --mode) mode="$2"; shift 2;;
    --signer-digest) digest="$2"; shift 2;;
    --apksigner) apksigner="$2"; shift 2;;
    --keep) keep=1; shift;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ -f "$apk" ] && [ -n "$appid" ] && [ -n "$out" ] || { echo "--apk, --app-id and --out are required" >&2; exit 2; }
case "$mode" in labauto|labpolicy) ;; *) echo "--mode must be labauto or labpolicy" >&2; exit 2;; esac
A=("$adb"); [ -n "$serial" ] && A+=(-s "$serial")
[ "$("${A[@]}" get-state)" = device ] || { echo "no device attached" >&2; exit 3; }
mkdir -p "$out"
# The scope's signer digest goes in lab-config.json as expectedSignerDigest: without it the lab sends the signals header WITHOUT the expected list on
# normal operations, the server gets builtin_sensitive_signals without the list and answers a Challenge (E04/E06/E07 401 challenge-required on 28/11).
# The lab sends zeros only on E05. Read it from the APK (apksigner) unless --signer-digest is given.
if [ -z "$digest" ] && [ -n "$apksigner" ]; then
  digest="$("$apksigner" verify --print-certs "$apk" | awk -F': ' '/certificate SHA-256 digest/{print $2; exit}')"
fi
echo "$digest" | grep -Eq '^[0-9a-f]{64}$' || { echo "need --signer-digest <64 hex> or --apksigner <path>" >&2; exit 2; }
base="https://exemplos-hml.sentomaru.com.br/android"
cfg="$(mktemp)"; trap 'rm -f "$cfg"' EXIT
cat > "$cfg" <<JSON
{"organization":"poc-eval","app":"lab-android","environment":"hml",
 "enrollmentUrl":"$base/integrity/v1/poc-eval/lab-android/hml/installations",
 "allowedHost":"exemplos-hml.sentomaru.com.br","challengeUrl":"$base/integrity/challenges",
 "demoUser":"lab","labBase":"$base/lab","expectedSignerDigest":"$digest","operation":"lab_basica","signedUrl":"$base/lab/basica"}
JSON
{ echo "model=$("${A[@]}" shell getprop ro.product.model | tr -d '\r') android=$("${A[@]}" shell getprop ro.build.version.release | tr -d '\r') sdk=$("${A[@]}" shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "battery=$("${A[@]}" shell dumpsys battery | tr -d '\r' | awk '/level/{print $2}')"
  echo "apk_sha256=$(shasum -a 256 "$apk" | cut -d' ' -f1)"; } > "$out/device.txt"
installed=0
cleanup() { [ "$keep" = 1 ] || [ "$installed" = 0 ] && return; "${A[@]}" shell am force-stop "$appid" || true; "${A[@]}" uninstall "$appid" >/dev/null || true
  "${A[@]}" shell pm list packages | grep -i sentomaru > "$out/packages-after-uninstall.txt" || true; }
trap 'rm -f "$cfg"; cleanup' EXIT
if "${A[@]}" shell pm list packages "$appid" | grep -qx "package:$appid"; then   # someone else's app (or a leftover): never touch it
  echo "$appid is already installed on the device; not installing, not removing" >&2; exit 4
fi
"${A[@]}" install -t "$apk" >/dev/null; installed=1           # no -r/-d: a differently signed package of the same id must fail loudly, never be removed here
"${A[@]}" shell mkdir -p "/sdcard/Android/data/$appid/files"
"${A[@]}" push "$cfg" "/sdcard/Android/data/$appid/files/lab-config.json" >/dev/null
"${A[@]}" logcat -c
act="$("${A[@]}" shell cmd package resolve-activity --brief "$appid" | tr -d '\r' | tail -1)"
"${A[@]}" shell am start -n "$act" -e unity "-$mode" >/dev/null
# labauto ends at "ROTEIRO COMPLETO"; labpolicy runs that script and THEN the policy events, so it ends at "== FIM".
done_marker="SentomaruLab ROTEIRO COMPLETO"; [ "$mode" = labpolicy ] && done_marker="SentomaruLab == FIM"
for n in $(seq 1 200); do
  sleep 2
  [ "$n" -gt 5 ] && [ -z "$("${A[@]}" shell pidof "$appid" 2>/dev/null | tr -d '\r')" ] && break   # the app died: stop waiting
  "${A[@]}" logcat -d -s Unity 2>/dev/null | grep -q "$done_marker" && break || true
done
"${A[@]}" logcat -d -s Unity | tr -d '\r' > "$out/logcat-unity.txt"
pid="$("${A[@]}" shell pidof "$appid" 2>/dev/null | tr -d '\r' || true)" || true
{ echo "pid_alive_at_end=${pid:-none}"; "${A[@]}" logcat -d -b crash,main,system -v threadtime | tr -d '\r' | grep -E "AndroidRuntime|FATAL|SIGSEGV|DEBUG|Sentomaru|sentomaru|ANR in" | head -200; } > "$out/logcat-crash-and-sentomaru.txt"
"${A[@]}" shell pm list packages | grep -i sentomaru > "$out/packages-after-run.txt" || true
echo "$out"
