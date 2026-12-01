#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Install a pinned binary tool after verifying its SHA-256.

    python3 tools/install_binary.py osv-scanner --dest ~/.local/bin

Reads config/binary-tools.json. Fails (exit 2) without installing anything when
the platform has no pinned asset, the download fails or the checksum differs.
Used by the GitHub and GitLab templates and for local installs, so the version
and checksum live in one place.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import tempfile
import urllib.request
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]


def platform_key() -> str:
    """"<system>-<machine>" as config/binary-tools.json names assets, e.g. linux-x86_64."""
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    return f"{platform.system().lower()}-{machine}"


def main(argv: list[str] | None = None) -> int:
    """Command line: download the pinned asset, check its SHA-256, and only then put it in place
    (atomically). Exit 2, installing nothing, on any problem."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tool")
    ap.add_argument("--dest", type=Path, required=True)
    ap.add_argument("--config", type=Path, default=KIT / "config" / "binary-tools.json")
    args = ap.parse_args(argv)
    spec = json.loads(args.config.read_text(encoding="utf-8"))["tools"].get(args.tool)
    if spec is None:
        print(f"install_binary: {args.tool} is not pinned in {args.config}", file=sys.stderr)
        return 2
    asset = spec["assets"].get(platform_key())
    if asset is None:
        print(f"install_binary: no pinned {args.tool} asset for {platform_key()}", file=sys.stderr)
        return 2
    try:
        with urllib.request.urlopen(asset["url"], timeout=120) as response:  # noqa: S310 - pinned https URL
            data = response.read()
    except OSError as error:
        print(f"install_binary: download failed: {error}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(data).hexdigest()
    if digest != asset["sha256"]:
        print(f"install_binary: checksum mismatch for {args.tool}: got {digest}", file=sys.stderr)
        return 2
    args.dest.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.dest, delete=False) as tmp:
        tmp.write(data)
    os.chmod(tmp.name, 0o755)
    target = args.dest / args.tool
    os.replace(tmp.name, target)
    print(f"install_binary: {args.tool} {spec['version']} -> {target} (sha256 verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
