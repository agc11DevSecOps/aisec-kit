#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Copy the MIT-licensed SAST rules from a GitLab sast-rules clone into the kit.

    git clone https://gitlab.com/gitlab-org/security-products/sast-rules.git /tmp/sast-rules
    git -C /tmp/sast-rules checkout <commit you reviewed>
    python3 tools/vendor_sast_rules.py --source /tmp/sast-rules

The repository is MIT, but some of its folders hold rules derived from LGPL or
"Commons Clause" sources. Those are left out: any path with "lgpl" in it, and any
file that mentions LGPL or Commons Clause. Only rule files (.yml/.yaml with a
top-level "rules" list) are copied, and with Opengrep on PATH (or --engine) any
rule it cannot parse is left out too, since one bad rule fails the whole scan. The result goes to rules/sast/gitlab/ with
rules/sast/gitlab/SOURCE.json (the commit, the license and the SHA-256 of every
file) and the repository's LICENSE, which MIT requires to travel with the rules, so tests/test_sast_rules.py can tell if a file was edited by hand.

Exits 2 without writing anything if the clone has local changes, a rule file does
not parse, or nothing is left to copy. Treat the clone as untrusted data: this
script only reads it as text and YAML, it never runs anything from it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

KIT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://gitlab.com/gitlab-org/security-products/sast-rules"
BLOCKED_TEXT = ("lgpl", "commons clause", "lesser general public")
SKIP_DIRS = {".git", ".gitlab", "ci", "scripts", "qa", "docs", "mappings", "dist"}


def git(source: Path, *args: str) -> str:
    """A git command in the clone; its output, stripped."""
    out = subprocess.run(["git", "-C", str(source), *args], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def classify(path: Path, rel: Path) -> tuple[str, str | None]:
    """Return ("copy", None) or ("skip"/"exclude", reason)."""
    if path.suffix not in {".yml", ".yaml"}:
        return "skip", "not yaml"
    parts = [p.lower() for p in rel.parts]
    if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
        return "skip", "tooling folder"
    if any("lgpl" in p for p in parts):
        return "exclude", "lgpl folder"
    text = path.read_text(encoding="utf-8", errors="replace")
    lowered = text.lower()
    hit = next((b for b in BLOCKED_TEXT if b in lowered), None)
    if hit:
        return "exclude", f"mentions {hit!r}"
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return "error", f"yaml: {str(error).splitlines()[0]}"
    if not (isinstance(data, dict) and isinstance(data.get("rules"), list) and data["rules"]):
        return "skip", "no rules list"
    return "copy", None


def engine_rejects(engine: str, staging: Path, empty: Path) -> dict[str, str]:
    """Rule files the engine cannot parse. One bad rule makes Opengrep exit 2, and G2 then
    (rightly) refuses the whole scan, so they are left out here and listed in SOURCE.json."""
    empty.mkdir(exist_ok=True)
    by_id = {}
    for path in staging.rglob("*.y*ml"):
        for rule in yaml.safe_load(path.read_bytes())["rules"]:
            by_id[str(rule.get("id"))] = path.relative_to(staging).as_posix()
    out = subprocess.run([engine, "scan", "--json", "--quiet", "--config", str(staging), str(empty)],
                         capture_output=True, text=True, check=False, timeout=600)
    try:
        report = json.loads(out.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(f"vendor_sast_rules: {engine} gave no JSON report: {error}") from None
    rejects = {}
    for item in report.get("errors", []):
        rule_id = str(item.get("rule_id") or "").rsplit(".", 1)[-1]
        if rule_id in by_id:
            rejects[by_id[rule_id]] = f"{Path(engine).name} cannot parse it: {str(item.get('type'))[:60]}"
        elif item.get("level") == "error":
            raise SystemExit(f"vendor_sast_rules: engine error not tied to a rule: {str(item.get('message'))[:200]}")
    return rejects


def _check_source(source: Path) -> tuple[str, Path] | None:
    """(commit, LICENSE file) of a clean git clone under the MIT licence, or None with the reason
    on stderr: only rules whose licence lets the kit redistribute them are copied."""
    try:
        revision = git(source, "rev-parse", "HEAD")
        if git(source, "status", "--porcelain"):
            print("vendor_sast_rules: the clone has local changes; use a clean checkout", file=sys.stderr)
            return None
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"vendor_sast_rules: {source} is not a git clone: {error}", file=sys.stderr)
        return None
    license_file = next(iter(sorted(source.glob("LICENSE*"))), None)
    license_text = license_file.read_text(encoding="utf-8", errors="replace") if license_file else ""
    if "MIT" not in license_text and "Permission is hereby granted, free of charge" not in license_text:
        print("vendor_sast_rules: the clone's LICENSE is not MIT; stopping", file=sys.stderr)
        return None
    return revision, license_file


def _stage(source: Path, staging: Path) -> tuple[dict, dict, dict, int]:
    """Copy the rule files to keep into staging (classify()). Returns (copied {path: {sha256}},
    excluded {path: reason}, errors {path: reason}, number of rules copied)."""
    copied: dict[str, dict[str, str]] = {}
    excluded: dict[str, str] = {}
    errors: dict[str, str] = {}
    rules = 0
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(source)
        verdict, reason = classify(path, rel)
        if verdict == "exclude":
            excluded[rel.as_posix()] = reason
        elif verdict == "error":
            errors[rel.as_posix()] = reason
        elif verdict == "copy":
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            target.write_bytes(data)
            # {"sha256": ...} rather than path -> hash, so G1 recognises it as a hash and not a secret.
            copied[rel.as_posix()] = {"sha256": hashlib.sha256(data).hexdigest()}
            rules += len(yaml.safe_load(data)["rules"])
    return copied, excluded, errors, rules


def main(argv: list[str] | None = None) -> int:
    """Command line: copy GitLab's MIT-licensed SAST rules from a clean clone into the kit, leave
    out LGPL or Commons Clause files and rules the engine cannot parse, and record the source,
    commit, licence and every file's hash in SOURCE.json. Exit 2 when the clone is not usable."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", type=Path, required=True, help="a git clone of GitLab sast-rules")
    ap.add_argument("--dest", type=Path, default=KIT / "rules" / "sast" / "gitlab")
    ap.add_argument("--engine", default=shutil.which("opengrep"),
                    help="Opengrep binary used to drop rules it cannot parse (default: opengrep on PATH)")
    args = ap.parse_args(argv)
    source = args.source.resolve()
    checked = _check_source(source)
    if checked is None:
        return 2
    revision, license_file = checked

    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp) / "gitlab"
        copied, excluded, errors, rules = _stage(source, staging)
        if errors:
            for name, reason in errors.items():
                print(f"vendor_sast_rules: {name}: {reason}", file=sys.stderr)
            return 2
        if not copied:
            print("vendor_sast_rules: nothing to copy", file=sys.stderr)
            return 2
        if args.engine:
            for rel, reason in engine_rejects(args.engine, staging, Path(tmp) / "empty").items():
                (staging / rel).unlink()
                rules -= len(yaml.safe_load(source.joinpath(rel).read_bytes())["rules"])
                del copied[rel]
                excluded[rel] = reason
        # MIT requires its copyright and permission notice to travel with the rules.
        (staging / "LICENSE").write_bytes(license_file.read_bytes())
        manifest = {
            "repository": REPOSITORY,
            "revision": revision,
            "license": "MIT",
            "license_file": {"sha256": hashlib.sha256(license_file.read_bytes()).hexdigest()},
            "rules": rules,
            "files": copied,
            "excluded": excluded,
        }
        (staging / "SOURCE.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.dest.exists():
            shutil.rmtree(args.dest)
        args.dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(staging, args.dest)
    print(f"vendor_sast_rules: {len(copied)} files, {rules} rules from {revision[:12]} -> {args.dest}")
    print(f"vendor_sast_rules: excluded {len(excluded)} files (lgpl / commons clause); listed in SOURCE.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
