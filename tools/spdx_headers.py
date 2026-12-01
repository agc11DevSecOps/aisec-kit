#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Copyright and license headers (SPDX, as REUSE defines them) on the kit's own files.

    python3 tools/spdx_headers.py --check    # exit 1 and list own files without the header
    python3 tools/spdx_headers.py --apply    # add it where missing; never touches third-party files

Own files are Python, shell and the kit's own rule YAML. Third-party or generated material keeps
its own notices and is never edited: the vendored GitLab rules, the modules generated from the
agentgateway proto, and the proto itself (see NOTICE). The header goes after a shebang line, so
scripts stay executable.
"""
from __future__ import annotations

import argparse
import fnmatch
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
HOLDER = "2026 Alberto Galán (Neocupsec)"
HEADER = [f"# SPDX-FileCopyrightText: {HOLDER}", "# SPDX-License-Identifier: Apache-2.0"]
OWN = ("*.py", "*.sh", "rules/sast/aisec/*.yaml")
THIRD_PARTY = ("rules/sast/gitlab/*", "*_pb2.py", "*_pb2_grpc.py", "*/proto/*", "*__pycache__*")


def own_files(root: Path = KIT) -> list[Path]:
    """The kit's own files that must carry the header (OWN patterns, minus THIRD_PARTY and outputs)."""
    files = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if not path.is_file() or any(fnmatch.fnmatch(rel, p) for p in THIRD_PARTY):
            continue
        if rel.split("/")[0] in {".git", "reports", "progress", "results"} or ".venv" in rel:
            continue
        if any(fnmatch.fnmatch(rel, p) for p in OWN):
            files.append(path)
    return files


def has_header(text: str) -> bool:
    """True when both SPDX lines are in the first four lines (after a possible shebang)."""
    head = text.splitlines()[:4]
    return all(line in head for line in HEADER)


def with_header(text: str) -> str:
    """The text with the SPDX lines added, after the shebang if there is one."""
    lines = text.splitlines(keepends=True)
    at = 1 if lines and lines[0].startswith("#!") else 0
    return "".join(lines[:at]) + "".join(line + "\n" for line in HEADER) + "".join(lines[at:])


def main(argv: list[str] | None = None) -> int:
    """Command line: --check lists files without the header (exit 1); --apply adds it."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--root", type=Path, default=KIT)
    args = parser.parse_args(argv)
    missing = [p for p in own_files(args.root) if not has_header(p.read_text(encoding="utf-8"))]
    if args.apply:
        for path in missing:
            path.write_text(with_header(path.read_text(encoding="utf-8")), encoding="utf-8")
        print(f"spdx_headers: added to {len(missing)} files")
        return 0
    for path in missing:
        print(f"spdx_headers: missing header: {path.relative_to(args.root).as_posix()}", file=sys.stderr)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
