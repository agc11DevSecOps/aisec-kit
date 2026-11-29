#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G6 evidence: verify a model's signature now, instead of trusting a recorded result.

Runs `model_signing verify key` on the model directory and writes the signature
record that `core/model_provenance.py admit` checks (exit status, signer,
manifest digest of the same files). The record is produced on every run, so a
model file changed after signing fails admission even if an old record said
"verified".

Signer identity for key-based signing is `key:sha256:<sha256 of the public key PEM>`
with issuer `local-key`; pin both in the admission policy's `signer`. Key-based
signing proves who holds the private key, not a person or workflow identity, and
publishes nothing (unlike Sigstore keyless, which records the signer's e-mail or
workflow in a public transparency log).

    python producers/model_verify.py --model-dir ~/models/prompt-guard-2 \\
        --signature .aisec/models/prompt-guard-2.sig --public-key .aisec/models/model-signing.pub.pem \\
        --out reports/aisec/model-signature.json

Exit codes: 0 record written (verification passed or failed: the record says which),
2 could not verify (tool missing, crashed, missing inputs): no record, admission denies.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import model_provenance as mp  # noqa: E402

ISSUER = "local-key"
VERIFY_OK, VERIFY_FAILED = 0, 1  # model_signing: 0 verified, 1 verification failed


def key_identity(public_key: Path) -> str:
    """The signer identity a key-based signature is pinned to: the SHA-256 of the public key."""
    return "key:sha256:" + hashlib.sha256(public_key.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    """Command line: verify the model's signature with model_signing and record the result bound to
    the manifest digest of these files (exit 0, verified or not: G6 decides); exit 2 when it cannot verify."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model-dir", type=Path, required=True)
    ap.add_argument("--signature", type=Path, required=True)
    ap.add_argument("--public-key", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tool", default="model_signing")
    args = ap.parse_args(argv)
    if args.out.exists():
        args.out.unlink()
    for label, path in (("signature", args.signature), ("public key", args.public_key)):
        if not path.is_file():
            print(f"model_verify: {label} not found: {path}", file=sys.stderr)
            return 2
    if shutil.which(args.tool) is None:
        print(f"model_verify: {args.tool} is not installed (requirements-model-tools-lock.txt)", file=sys.stderr)
        return 2
    try:
        digest = mp.manifest_digest(mp.hash_model_dir(args.model_dir))  # refuses symlinks and empty dirs
    except mp.ProvenanceError as error:
        print(f"model_verify: {error}", file=sys.stderr)
        return 2
    done = subprocess.run([args.tool, "verify", "key", str(args.model_dir), "--signature", str(args.signature),
                           "--public_key", str(args.public_key), "--no-ignore-git-paths"],
                          capture_output=True, text=True, check=False, timeout=900)
    if done.returncode not in (VERIFY_OK, VERIFY_FAILED):
        tail = " | ".join((done.stdout + done.stderr).strip().splitlines()[-2:])[:300]
        print(f"model_verify: {args.tool} exited {done.returncode}: {tail}", file=sys.stderr)
        return 2
    record = {
        "tool": "model_signing", "method": "key",
        "exit_status": done.returncode,
        "identity": key_identity(args.public_key),
        "issuer": ISSUER,
        "signature_sha256": mp._sha256_file(args.signature),
        "manifest_sha256": digest,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"model_verify: {'verified' if done.returncode == VERIFY_OK else 'VERIFICATION FAILED'} "
          f"({record['identity'][:27]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
