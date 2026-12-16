# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Recompute hashes of reviewed prompts, skills, policies, and tool descriptors (G7).

Reads a reviewed-artifacts manifest (path, sha256, reviewed), adds
`actual_sha256` for each entry, and writes the evidence file the gate engine
evaluates. Run `--update` only after a human has reviewed the changed files:
it rewrites the pinned hashes and should appear in the pull request diff.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def sha256(path: Path) -> str | None:
    """SHA-256 of a file, or None when it does not exist (a reviewed artifact that disappeared)."""
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def main(argv: list[str] | None = None) -> int:
    """Command line: record each reviewed artifact's current hash next to its pinned one for G7,
    or with --update re-pin them after a review. Refuses paths outside the repository (exit 2)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--update", action="store_true", help="re-pin hashes after human review")
    args = parser.parse_args(argv)

    ROOT = args.root.resolve()
    data = json.loads(args.manifest.read_text(encoding="utf-8"))
    for artifact in data["artifacts"]:
        target = (ROOT / artifact["path"]).resolve()
        if not target.is_relative_to(ROOT):
            print(f"refusing path outside repository: {artifact['path']}", file=sys.stderr)
            return 2
        artifact["actual_sha256"] = sha256(target)

    if args.update:
        missing = [a["path"] for a in data["artifacts"] if a["actual_sha256"] is None]
        if missing:
            print(f"cannot pin files that do not exist: {', '.join(missing)}", file=sys.stderr)
            return 2
        for artifact in data["artifacts"]:
            artifact["sha256"] = artifact.pop("actual_sha256")
        args.manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"re-pinned {len(data['artifacts'])} artifacts in {args.manifest}")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
