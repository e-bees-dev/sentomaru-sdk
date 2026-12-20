#!/usr/bin/env python3
"""Builds the Unity package tarball (D-22d).

The repository versions the package sources (sdk/unity/package/<name>); the facade sources (sdk/dotnet/Sentomaru.Hybrid) are copied in at
build time with `#nullable enable` prepended (Unity does not set it per assembly), the .meta files UPM needs are generated with
deterministic GUIDs, and binaries (the Android AARs, the iOS xcframework) are added only from directories the caller names: they are
build outputs, never versioned (verification/check_no_binaries.py). The tarball is byte-reproducible (sorted entries, fixed mtime).

  python3 sdk/unity/tools/package_unity.py --out build/unity [--android-libs DIR] [--ios-xcframework DIR]

Prints the tarball path and its SHA-256, and writes `SHA256SUMS` next to it (`<sha>  <file>`). It publishes nothing.
`--check-inputs` makes the build refuse binary inputs that are not what the package expects (the AAR set, the xcframework layout), so a
wrong directory fails here and not in the Editor.
"""
import argparse
import gzip
import hashlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKAGE_DIR = ROOT / "sdk/unity/package/com.ebees.sentomaru.unity"
FACADE_DIR = ROOT / "sdk/dotnet/Sentomaru.Hybrid"
# MalwareList reads its JSON with System.Text.Json, absent from netstandard2.1 (Sentomaru.Hybrid.csproj removes it for that target too).
FACADE_EXCLUDE = {"MalwareList.cs"}
MTIME = 1_700_000_000  # fixed: reproducible archive


def guid(rel: str) -> str:
    # GUID estável do .meta do Unity (não é segurança): usedforsecurity=False deixa o mesmo valor e diz isso ao FIPS e ao SAST.
    return hashlib.md5(("com.ebees.sentomaru.unity/" + rel).encode(), usedforsecurity=False).hexdigest()


def meta_text(rel: str, is_dir: bool) -> str:
    if is_dir:
        body = "folderAsset: yes\nDefaultImporter:\n  externalObjects: {}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n"
    elif rel.endswith(".cs"):
        body = ("MonoImporter:\n  externalObjects: {}\n  serializedVersion: 2\n  defaultReferences: []\n  executionOrder: 0\n  icon: {instanceID: 0}\n"
                "  userData: \n  assetBundleName: \n  assetBundleVariant: \n")
    elif rel.endswith(".asmdef"):
        body = "AssemblyDefinitionImporter:\n  externalObjects: {}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n"
    else:
        body = "DefaultImporter:\n  externalObjects: {}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n"
    return f"fileFormatVersion: 2\nguid: {guid(rel)}\n{body}"


def tilde(rel: str) -> bool:
    """Folders ending in ~ (Samples~, Documentation~) are ignored by Unity and take no .meta."""
    return any(part.endswith("~") for part in Path(rel).parts)


def stage(dest: Path, android_libs: Path | None, ios_xcframework: Path | None) -> None:
    shutil.copytree(PACKAGE_DIR, dest)
    core = dest / "Runtime/Core"
    for src in sorted(FACADE_DIR.glob("*.cs")):
        if src.name in FACADE_EXCLUDE:
            continue
        text = src.read_text(encoding="utf-8")
        if "#nullable" not in text:
            text = "#nullable enable\n" + text
        (core / src.name).write_text(text, encoding="utf-8")
    if android_libs:
        target = dest / "Runtime/Plugins/Android"
        for lib in sorted(android_libs.iterdir()):
            if lib.suffix in (".aar", ".jar"):
                shutil.copy2(lib, target / lib.name)
    if ios_xcframework:
        shutil.copytree(ios_xcframework, dest / "Runtime/Plugins/iOS" / ios_xcframework.name)
    for path in sorted(dest.rglob("*")):
        rel = path.relative_to(dest).as_posix()
        if path.suffix == ".meta" or tilde(rel):
            continue
        # files inside an .xcframework are one unit for Unity: one .meta for the bundle folder, none inside
        if any(part.endswith(".xcframework") for part in path.relative_to(dest).parts[:-1]):
            continue
        (dest / (rel + ".meta")).write_text(meta_text(rel, path.is_dir()), encoding="utf-8")


def tarball(staged: Path, out: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(staged.rglob("*")):
            info = tar.gettarinfo(str(path), arcname="package/" + path.relative_to(staged).as_posix())
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = MTIME
            info.mode = 0o755 if path.is_dir() else 0o644
            if path.is_dir():
                tar.addfile(info)
            else:
                with path.open("rb") as handle:
                    tar.addfile(info, handle)
    with out.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz:
        gz.write(buffer.getvalue())


def build(out_dir: Path, android_libs: Path | None = None, ios_xcframework: Path | None = None) -> tuple[Path, str]:
    version = json.loads((PACKAGE_DIR / "package.json").read_text(encoding="utf-8"))["version"]
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"com.ebees.sentomaru.unity-{version}.tgz"
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "package"
        stage(staged, android_libs, ios_xcframework)
        tarball(staged, out)
    return out, hashlib.sha256(out.read_bytes()).hexdigest()


def check_inputs(android_libs: Path | None, ios_xcframework: Path | None) -> list[str]:
    """Problems with the binary inputs; empty when they look like what the package needs."""
    problems = []
    if android_libs:
        names = {p.name for p in android_libs.iterdir()}
        if "sentomaru-unity.aar" not in names:
            problems.append("android-libs: sentomaru-unity.aar not found")
        if not any(n.endswith((".aar", ".jar")) and n != "sentomaru-unity.aar" for n in names):
            problems.append("android-libs: no dependency .aar/.jar next to sentomaru-unity.aar (the AAR does not embed them)")
    if ios_xcframework:
        if ios_xcframework.suffix != ".xcframework":
            problems.append("ios-xcframework: not a .xcframework directory")
        if not (ios_xcframework / "Info.plist").is_file():
            problems.append("ios-xcframework: Info.plist missing")
        if not any(c.is_dir() and c.name.startswith("ios-") for c in ios_xcframework.iterdir()):
            problems.append("ios-xcframework: no ios-* slice")
    return problems


def write_checksums(tgz: Path, digest: str) -> Path:
    sums = tgz.parent / "SHA256SUMS"
    sums.write_text(f"{digest}  {tgz.name}\n", encoding="utf-8")
    return sums


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--android-libs", type=Path)
    parser.add_argument("--ios-xcframework", type=Path)
    parser.add_argument("--check-inputs", action="store_true")
    args = parser.parse_args()
    for given in (args.android_libs, args.ios_xcframework):
        if given and not given.exists():
            print(f"missing: {given}", file=sys.stderr)
            return 2
    if args.check_inputs:
        problems = check_inputs(args.android_libs, args.ios_xcframework)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            return 3
    out, digest = build(args.out, args.android_libs, args.ios_xcframework)
    write_checksums(out, digest)
    print(out)
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
