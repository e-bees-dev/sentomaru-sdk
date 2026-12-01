#!/usr/bin/env python3
"""Plano 37: the tools bundle of the public distribution repository (e-bees-dev/sentomaru-shield).

  package_shield_tools.py --root <monorepo or sentomaru-sdk checkout> --version <cli version> --out <dir>

Writes <out>/sentomaru-shield-tools-<version>.tar.gz with exactly the files the Actions of the distribution repository
run (the CLI verifiers, the policy gate and what it reads), at their repository paths, so `policy_gate.py` finds
`contracts/devsecops/...` through its own ROOT as in the monorepo. Deterministic: sorted entries, mtime 0, owner 0,
mode 0644 (0755 for the scripts), gzip without a name or timestamp; the same sources give the same bytes, which the
release workflow of the distribution repository attests (`actions/attest-build-provenance`) and the Action verifies
(`gh attestation verify`) before extracting. Prints the bundle path and its SHA-256. Stdlib only.
"""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile

FILES = (
    "tools/devsecops/verify_cli.py",
    "tools/devsecops/download_cli.py",
    "tools/devsecops/unpack_attested_cli.py",
    "tools/devsecops/policy_gate.py",
    "tools/devsecops/osv_versions.py",
    "tools/devsecops/policy-gate.requirements.lock",
    "tools/shield/verify_release.py",
    "contracts/devsecops/protect-profile-v1.schema.json",
    # plano 37 etapa 3: the sdk Action verifies the signed SDK set read from CodeArtifact (verify_sdk.py, the release key)
    "tools/devsecops/verify_sdk.py",
    "contracts/devsecops/keys/shield-cli-release-hml-g1.pub",
)
DIRECTORIES = ("contracts/devsecops/schemas/cyclonedx",)
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class Failed(Exception):
    pass


def members(root):
    names = list(FILES)
    for directory in DIRECTORIES:
        base = root / directory
        if not base.is_dir():
            raise Failed("missing-" + directory)
        names += [str(p.relative_to(root)).replace("\\", "/") for p in base.rglob("*") if p.is_file()]
    for name in names:
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise Failed("missing-" + name)
    return sorted(set(names))


def build(root, version):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in members(root):
            data = (root / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if name.endswith(".py") else 0o644
            tar.addfile(info, io.BytesIO(data))
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=packed, mtime=0) as gz:
        gz.write(raw.getvalue())
    return f"sentomaru-shield-tools-{version}.tar.gz", packed.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--root", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args(argv)
    try:
        if not VERSION.fullmatch(args.version):
            raise Failed("version")
        name, data = build(Path(args.root), args.version)
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        target = out / name
        if target.exists():
            raise Failed("exists")
        target.write_bytes(data)
    except Failed as e:
        print(f"tools-bundle-failed: {e}", file=sys.stderr)
        return 1
    print(f"{target} {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
