#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G6 evidence: ModelScan over the admitted model directory.

ModelScan exits 0 (scanned, no issues), 1 (issues found), 2 (scan failed),
3 (no supported files) or 4 (usage error). Exit 3 happens for a model shipped
only in safetensors: ModelScan has nothing to scan because the format cannot
carry code. That is accepted here only when every file in the directory is a
format with no code-execution path (the same allow-list admission uses); any
other file makes it a failure, so an unreadable `.bin` or `.pkl` never passes.

    python producers/model_scan.py --model-dir ~/models/prompt-guard-2-86m --out reports/aisec/modelscan.json

Exit codes: 0 evidence written, 2 no evidence (the gate fails closed).
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import model_provenance as mp  # noqa: E402

CLEAN, ISSUES, NO_SUPPORTED_FILES = 0, 1, 3


def main(argv: list[str] | None = None) -> int:
    """Command line: ModelScan's report for G6 (exit 0), or no report (exit 2) when it is missing,
    fails or cannot scan a file that could run code. A folder of only safetensors and metadata is
    recorded as nothing to scan."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tool", default="modelscan")
    args = ap.parse_args(argv)
    if args.out.exists():
        args.out.unlink()
    if shutil.which(args.tool) is None:
        print(f"model_scan: {args.tool} is not installed (requirements-model-tools-lock.txt)", file=sys.stderr)
        return 2
    try:
        unsafe = mp.check_format(args.model_dir)  # also refuses symlinks and empty directories
    except mp.ProvenanceError as error:
        print(f"model_scan: {error}", file=sys.stderr)
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    done = subprocess.run([args.tool, "-p", str(args.model_dir), "-r", "json", "-o", str(args.out)],
                          capture_output=True, text=True, check=False, timeout=1800)
    if done.returncode == NO_SUPPORTED_FILES and not unsafe and args.out.is_file():
        report = json.loads(args.out.read_text(encoding="utf-8"))
        report["aisec"] = {"no_supported_files": True,
                           "reason": "every file is a format with no code-execution path; nothing for ModelScan to scan"}
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("model_scan: no code-capable files (safetensors and metadata only)")
        return 0
    if done.returncode in (CLEAN, ISSUES) and args.out.is_file():
        print(f"model_scan: modelscan exit {done.returncode}")
        return 0
    args.out.unlink(missing_ok=True)
    detail = ", ".join(unsafe[:5]) if done.returncode == NO_SUPPORTED_FILES else \
        " | ".join((done.stdout + done.stderr).strip().splitlines()[-2:])[:300]
    print(f"model_scan: modelscan exit {done.returncode}; no evidence ({detail})", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
