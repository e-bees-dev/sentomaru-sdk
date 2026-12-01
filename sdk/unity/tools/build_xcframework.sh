#!/usr/bin/env bash
# Builds SentomaruHybridCore.xcframework (a STATIC library, device arm64 and optionally the arm64 simulator) from sdk/ios-hybrid-core,
# for the Unity package (Runtime/Plugins/iOS). macOS with Xcode only. Builds and packs; publishes nothing.
#
#   bash sdk/unity/tools/build_xcframework.sh [--out DIR] [--with-simulator]
#
# Why static: the Unity iOS adapter imports `sentomaru_call` / `sentomaru_free` with DllImport("__Internal"), which resolves symbols
# linked into the player itself. Each slice is the three SwiftPM targets (SentomaruCore, Sentomaru, SentomaruHybridCore) merged into
# one .a with libtool. The simulator slice has no App Attest (enroll answers Unsupported:APP_ATTEST); the device slice is the one that
# matters. Output: DIR/SentomaruHybridCore.xcframework (default DIR = build/unity-xcframework). Pass that folder to
# `package_unity.py --ios-xcframework`.
set -euo pipefail

[[ "$(uname)" == Darwin ]] || { echo "macOS with Xcode only" >&2; exit 2; }
command -v xcodebuild >/dev/null && command -v swift >/dev/null || { echo "Xcode (swift, xcodebuild) not found" >&2; exit 2; }

root="$(cd "$(dirname "$0")/../../.." && pwd)"
out="$root/build/unity-xcframework"
simulator=0
while (($#)); do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --with-simulator) simulator=1; shift ;;
    -h|--help) sed -n 2,13p "$0"; exit 0 ;;
    *) echo "usage: $0 [--out DIR] [--with-simulator]" >&2; exit 2 ;;
  esac
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
args=()

build_slice() {  # build_slice <name> <sdk: iphoneos|iphonesimulator> <triple>
  local name="$1" sdk="$2" triple="$3" sdkpath
  sdkpath="$(xcrun --sdk "$sdk" --show-sdk-path)"
  echo "== $name ($triple)"
  (cd "$root/sdk/ios-hybrid-core" && swift build -c release --triple "$triple" --sdk "$sdkpath" --scratch-path "$work/$name" \
      -Xswiftc -file-prefix-map -Xswiftc "$root=/sentomaru" -Xswiftc -debug-prefix-map -Xswiftc "$root=/sentomaru") \
    >"$work/$name.log" 2>&1 || { tail -40 "$work/$name.log" >&2; echo "swift build failed ($name)" >&2; exit 1; }
  local products
  products="$(dirname "$(find "$work/$name" -name SentomaruHybridCore.o -path '*Products*' | head -1)")"
  [[ -f "$products/SentomaruHybridCore.o" ]] || { echo "SentomaruHybridCore.o not found under $work/$name" >&2; exit 1; }
  mkdir -p "$work/lib/$name"
  libtool -static -o "$work/lib/$name/libSentomaruHybridCore.a" "$products/SentomaruCore.o" "$products/Sentomaru.o" "$products/SentomaruHybridCore.o"
  # No build-machine path leaves in the library: -file-prefix-map covers #file literals, `strip -S` drops the debug stabs (N_OSO/N_SO).
  strip -S "$work/lib/$name/libSentomaruHybridCore.a" 2>/dev/null
  for symbol in _sentomaru_call _sentomaru_free; do
    nm -gU "$work/lib/$name/libSentomaruHybridCore.a" 2>/dev/null | grep -q " T $symbol\$" || { echo "$symbol missing in $name slice" >&2; exit 1; }
  done
  args+=(-library "$work/lib/$name/libSentomaruHybridCore.a")
}

build_slice device iphoneos arm64-apple-ios15.0
((simulator)) && build_slice simulator iphonesimulator arm64-apple-ios15.0-simulator

rm -rf "$out/SentomaruHybridCore.xcframework"
xcodebuild -create-xcframework "${args[@]}" -output "$out/SentomaruHybridCore.xcframework"
echo "ok: $out/SentomaruHybridCore.xcframework"
