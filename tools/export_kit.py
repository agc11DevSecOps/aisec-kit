#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Export the kit from the repository that develops it into a standalone repository tree.

    python3 <kit folder>/tools/export_kit.py --out ~/aisec-kit
    python3 <kit folder>/tools/export_kit.py --verify ~/aisec-kit

Everything comes from git at HEAD, never from the working tree, and the kit folder must have no
uncommitted or untracked changes. The export:
  - copies every tracked file of the kit folder, except the lab's own history (EXCLUDED);
  - places packaging/ at the root of the new repository (LICENSE, NOTICE, CI, .aisec/ ...);
  - adds the reusable workflow at .github/workflows/aisec-kit.yml;
  - keeps from the repository's .secrets.baseline and .aisec/reviewed_artifacts.json only the
    entries under the kit folder, with the kit prefix removed: audited fixtures stay audited and
    reviewed prompts stay reviewed, with the same hashes;
  - writes EXPORT.json: source repository, revision, and the SHA-256 and origin of every file.
--verify recomputes every hash, refuses files that are missing or not in EXPORT.json, and compares
each file against its origin in git at the recorded revision. The export always ends with a verify.
Exit code 2 on any refusal or mismatch.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import subprocess
import sys
from pathlib import Path, PurePosixPath

KIT = Path(__file__).resolve().parents[1]
# Lab history and measurements, and the lab's Spanish documents. packaging/* and the reusable
# workflow's source are not copied as they are: PACKAGING puts each where a repository needs it,
# so the exported kit holds the workflow once, at .github/workflows/aisec-kit.yml.
EXCLUDED = ("BITACORA.md", "FASE9.md", "DOCUMENTACION.md", "Doc_ES", "progress/*", "results/*", "packaging/*",
            "adapters/github/*", "*__pycache__*", "*.pyc")
PACKAGING = {
    "packaging/LICENSE": "LICENSE",
    "packaging/NOTICE": "NOTICE",
    "packaging/CONTRIBUTING.md": "CONTRIBUTING.md",
    "packaging/SECURITY.md": "SECURITY.md",
    "packaging/CHANGELOG.md": "CHANGELOG.md",
    "packaging/gitignore": ".gitignore",
    "packaging/github/workflows/ci.yml": ".github/workflows/ci.yml",
    "packaging/aisec/profiles.json": ".aisec/profiles.json",
    "packaging/aisec/mcp-gateway.json": ".aisec/mcp-gateway.json",
    "packaging/aisec/agents.manifest.json": ".aisec/agents.manifest.json",
    "adapters/github/ai-secure-pipeline.yml": ".github/workflows/aisec-kit.yml",
}
MANIFEST = "EXPORT.json"
BASELINE = ".secrets.baseline"
REVIEWED = ".aisec/reviewed_artifacts.json"
REVIEWED_DESCRIPTION = ("System prompts, skills, tool descriptors, guardrail policies and calibrations that change "
                        "model or agent behaviour. After review, re-pin with: python producers/hash_manifest.py "
                        "--root . --manifest .aisec/reviewed_artifacts.json --out /dev/null --update")


class ExportError(Exception):
    pass


def git(repo: Path, *args: str) -> bytes:
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if done.returncode != 0:
        raise ExportError(f"git {' '.join(args)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def kit_location(kit: Path) -> tuple[Path, str]:
    root = Path(git(kit, "rev-parse", "--show-toplevel").decode().strip())
    rel = kit.resolve().relative_to(root.resolve()).as_posix()
    return root, "" if rel == "." else rel


def baseline_for_kit(source: dict, prefix: str) -> dict:
    """Entries under the kit folder only, with the prefix removed; plugins and filters unchanged."""
    out = dict(source)
    results = source.get("results") or {}
    out["results"] = {}
    for path, entries in results.items():
        if prefix and not path.startswith(prefix + "/"):
            continue
        new = path[len(prefix) + 1:] if prefix else path
        out["results"][new] = [dict(e, filename=new) for e in entries]
    return out


def reviewed_for_kit(source: dict, prefix: str) -> dict:
    """G7 entries under the kit folder only, prefix removed: what was reviewed stays reviewed,
    with the same hash, and nothing becomes reviewed that was not."""
    out = dict(source)
    # The lab's description speaks of the lab (in Spanish, with the lab's paths): the kit's own.
    out["description"] = REVIEWED_DESCRIPTION
    out["artifacts"] = []
    for entry in source.get("artifacts") or []:
        path = str(entry.get("path", ""))
        if prefix and not path.startswith(prefix + "/"):
            continue
        out["artifacts"].append(dict(entry, path=path[len(prefix) + 1:] if prefix else path))
    return out


def export(kit: Path, out: Path) -> dict:
    root, prefix = kit_location(kit)
    pathspec = prefix or "."
    if git(root, "status", "--porcelain", "--untracked-files=all", "--", pathspec).strip():
        raise ExportError(f"{pathspec} has uncommitted or untracked changes: commit them first")
    if out.exists() and any(out.iterdir()):
        raise ExportError(f"{out} exists and is not empty")
    revision = git(root, "rev-parse", "HEAD").decode().strip()
    tracked = [p for p in git(root, "ls-files", "-z", "--", pathspec).decode().split("\0") if p]
    # git records whether a file is executable (mode 100755); a copy of the bytes alone loses it,
    # and tools/eval_runner.sh arrived in the kit without +x (2026-11-26).
    executable = {line.split("\t", 1)[1] for line in
                  git(root, "ls-tree", "-r", "-z", revision, "--", pathspec).decode().split("\0")
                  if line.startswith("100755 ")}
    files: dict[str, dict] = {}
    excluded: list[str] = []

    def put(dest: str, data: bytes, origin: str) -> None:
        if dest in files:
            raise ExportError(f"two sources for {dest}")
        target = out / dest
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if origin in executable:
            target.chmod(0o755)
        files[dest] = {"sha256": sha256(data), "from": origin}

    for path in tracked:
        rel = PurePosixPath(path).relative_to(prefix).as_posix() if prefix else path
        data = git(root, "show", f"{revision}:{path}")
        if rel in PACKAGING:
            put(PACKAGING[rel], data, path)
        if any(fnmatch.fnmatch(rel, pattern) for pattern in EXCLUDED):
            if rel not in PACKAGING:
                excluded.append(rel)
            continue
        put(rel, data, path)
    missing = [src for src in PACKAGING if (f"{prefix}/{src}" if prefix else src) not in tracked]
    if missing:
        raise ExportError(f"packaging files not tracked in git: {missing}")

    baseline_path = f"{BASELINE}" if not prefix else BASELINE
    try:
        source_baseline = json.loads(git(root, "show", f"{revision}:{baseline_path}"))
    except ExportError:
        source_baseline = None
    if source_baseline is not None:
        data = (json.dumps(baseline_for_kit(source_baseline, prefix), indent=2) + "\n").encode()
        put(BASELINE, data, f"{baseline_path} (entries under {prefix or '.'})")

    try:
        source_reviewed = json.loads(git(root, "show", f"{revision}:{REVIEWED}"))
    except ExportError:
        source_reviewed = None
    if source_reviewed is not None:
        data = (json.dumps(reviewed_for_kit(source_reviewed, prefix), indent=2) + "\n").encode()
        put(REVIEWED, data, f"{REVIEWED} (entries under {prefix or '.'})")

    remote = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"],
                            capture_output=True, text=True, check=False).stdout.strip()
    manifest = {"source_repository": remote, "revision": revision, "kit_path": prefix or ".",
                "files": dict(sorted(files.items())), "excluded": sorted(excluded)}
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify(out: Path, kit: Path | None = None) -> list[str]:
    """Problems found; an empty list means the tree is exactly what EXPORT.json says."""
    manifest = json.loads((out / MANIFEST).read_text(encoding="utf-8"))
    problems = []
    on_disk = {p.relative_to(out).as_posix() for p in out.rglob("*")
               if p.is_file() and ".git" not in p.relative_to(out).parts and p.name != MANIFEST}
    for extra in sorted(on_disk - set(manifest["files"])):
        problems.append(f"not in {MANIFEST}: {extra}")
    root = kit_location(kit)[0] if kit else None
    for dest, entry in manifest["files"].items():
        path = out / dest
        if not path.is_file():
            problems.append(f"missing: {dest}")
            continue
        data = path.read_bytes()
        if sha256(data) != entry["sha256"]:
            problems.append(f"changed since export: {dest}")
        origin = entry["from"]
        if root is not None and " (" not in origin:
            try:
                source = git(root, "show", f"{manifest['revision']}:{origin}")
            except ExportError:
                problems.append(f"origin not in git at {manifest['revision'][:12]}: {origin}")
                continue
            if sha256(source) != entry["sha256"]:
                problems.append(f"differs from {origin} at {manifest['revision'][:12]}: {dest}")
    lab = [d for d in manifest["files"] if PurePosixPath(d).parts[0].startswith("fase")]
    problems += [f"lab path exported: {d}" for d in lab]
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", type=Path, help="empty or new folder for the standalone repository")
    group.add_argument("--verify", type=Path, help="exported folder to check against EXPORT.json and git")
    args = parser.parse_args(argv)
    try:
        target = (args.out or args.verify).expanduser().resolve()
        if args.out:
            manifest = export(KIT, target)
            print(f"export_kit: {len(manifest['files'])} files from {manifest['revision'][:12]} -> {target}"
                  f" ({len(manifest['excluded'])} lab files left out)")
        problems = verify(target, KIT)
    except (ExportError, OSError, json.JSONDecodeError, KeyError) as error:
        print(f"export_kit: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"export_kit: {problem}", file=sys.stderr)
    if problems:
        return 2
    print(f"export_kit: verified {target}: every file matches {MANIFEST} and git")
    return 0


if __name__ == "__main__":
    sys.exit(main())
