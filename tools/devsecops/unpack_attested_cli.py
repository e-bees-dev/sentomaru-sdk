#!/usr/bin/env python3
"""Plano 37 (Q4): verify a `sentomaru protect` zip by its GitHub artifact attestation, then (only then) unpack it.

  unpack_attested_cli.py --zip <sentomaru-protect-<v>.zip> --version <v> \
      --repository e-bees-dev/sentomaru-shield \
      --signer-workflow e-bees-dev/sentomaru-shield/.github/workflows/release.yml \
      [--source-ref refs/heads/main] [--gh gh] [--dest <dir>]

The zip is read once into memory and written to a private 0700 directory; `gh attestation verify` checks that copy
against the identity of the distribution repository (the repository, the workflow that signed it, its ref, and a
GitHub-hosted runner: --deny-self-hosted-runners), and the attested subject digest must be the digest of the bytes in
memory. Only those bytes are unpacked, with the same rules as verify_cli.py (no absolute paths, `..`, links or entries
outside `sentomaru-protect-<v>/`). Prints the path of the `sentomaru` launcher. Exit 1 with `cli-invalid: <code>` on
stderr; nothing is unpacked on failure. The release-key pin (verify_cli.py) stays the fallback for whoever cannot
use GitHub attestations. Needs GH_TOKEN (the job token is enough: the attestations of a public repository are public).
Stdlib + gh.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_cli  # noqa: E402  (unpack: the same extraction rules as the pinned-key path)

REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
WORKFLOW = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")
REF = re.compile(r"refs/(heads|tags)/[A-Za-z0-9_./-]+")
MAX_ZIP = 256 << 20


class Invalid(Exception):
    pass


def attested_digests(document):
    """The sha256 subject digests of every verified statement in `gh attestation verify --format json`."""
    digests = set()
    if not isinstance(document, list):
        return digests
    for item in document:
        statement = (item or {}).get("verificationResult", {}).get("statement", {}) if isinstance(item, dict) else {}
        for subject in statement.get("subject", []) or []:
            value = (subject or {}).get("digest", {}).get("sha256") if isinstance(subject, dict) else None
            if isinstance(value, str):
                digests.add(value)
    return digests


def verify(args):
    if not verify_cli.VERSION.fullmatch(args.version):
        raise Invalid("version")
    if not REPOSITORY.fullmatch(args.repository) or not WORKFLOW.fullmatch(args.signer_workflow) or not REF.fullmatch(args.source_ref):
        raise Invalid("identity")
    if not args.signer_workflow.startswith(args.repository + "/"):
        raise Invalid("identity")
    prefix = f"sentomaru-protect-{args.version}"
    source = Path(args.zip)
    if not source.is_file() or source.is_symlink():
        raise Invalid("missing-zip")
    with open(source, "rb") as f:
        data = f.read(MAX_ZIP + 1)
    if len(data) > MAX_ZIP:
        raise Invalid("zip-too-large")
    digest = hashlib.sha256(data).hexdigest()
    dest = Path(args.dest) if args.dest else Path(tempfile.mkdtemp(prefix="sentomaru-cli-")) / "cli"
    if dest.exists():
        raise Invalid("dest-exists")
    work = Path(tempfile.mkdtemp(prefix="sentomaru-attest-"))
    os.chmod(work, 0o700)  # nosemgrep: insecure-file-permissions -- 0o700 é só do dono; a regra compara o número (0o700 > 0o650)
    try:
        copy = work / f"{prefix}.zip"
        with open(copy, "xb") as f:
            f.write(data)
        command = [args.gh, "attestation", "verify", str(copy), "--repo", args.repository,
                   "--signer-workflow", args.signer_workflow, "--source-ref", args.source_ref,
                   "--deny-self-hosted-runners", "--format", "json"]
        try:
            done = subprocess.run(command, capture_output=True, timeout=180, check=False)  # nosemgrep: dangerous-subprocess-use-audit -- argv em lista, sem shell; executável fixo, fixado por hash ou do operador
        except (OSError, subprocess.TimeoutExpired):
            raise Invalid("gh-unavailable")
        if done.returncode != 0:
            raise Invalid("attestation")
        try:
            document = json.loads(done.stdout)
        except ValueError:
            raise Invalid("attestation-output")
        if digest not in attested_digests(document):
            raise Invalid("attestation-subject")
        try:
            launcher = verify_cli.unpack(io.BytesIO(data), dest, prefix)
        except verify_cli.Invalid as e:
            shutil.rmtree(dest, ignore_errors=True)
            raise Invalid(str(e))
        except Exception:
            shutil.rmtree(dest, ignore_errors=True)
            raise Invalid("zip")
        if not launcher.is_file():
            shutil.rmtree(dest, ignore_errors=True)
            raise Invalid("launcher-missing")
        return launcher
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--zip", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--repository", default="e-bees-dev/sentomaru-shield")
    p.add_argument("--signer-workflow", default="e-bees-dev/sentomaru-shield/.github/workflows/release.yml")
    p.add_argument("--source-ref", default="refs/heads/main")
    p.add_argument("--gh", default="gh")
    p.add_argument("--dest")
    args = p.parse_args(argv)
    try:
        print(verify(args))
    except Invalid as e:
        print(f"cli-invalid: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
