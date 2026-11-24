# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Static review of MCP client configuration files (standard library only).

An MCP server entry is an instruction to run a program or call a URL with the
agent's authority. This producer reads the configuration as data and reports
entries that can change after review (unpinned packages, mutable images), leak
credentials (inline secrets, plain HTTP) or were never reviewed (not in the
allow-list, or changed since their hash was pinned). It never starts a server.

Output contract: {"producer": "mcp-guard", "findings": [...]}
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

CONFIG_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "mcp_settings.json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "reports", "work", ".tools"}
SECRET_KEY = re.compile(r"(key|token|secret|password|passwd|authorization|credential)", re.I)
REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?$|^\$\{\{.*\}\}$|^<.*>$|^$")
EXACT_NPM = re.compile(r"^(@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+[\w.+-]*$")
EXACT_PY = re.compile(r"^[\w.-]+(\[[\w,.-]+\])?==\d+(\.\d+)*[\w.+-]*$")
LOOPBACK = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$)", re.I)


def canonical_hash(entry: dict) -> str:
    """Hash of the launch-relevant fields; secret values are replaced by their key names."""
    env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    view = {"command": entry.get("command"), "args": entry.get("args"), "url": entry.get("url"),
            "type": entry.get("type"), "env_keys": sorted(env), "header_keys": sorted(headers)}
    return hashlib.sha256(json.dumps(view, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _finding(rule: str, severity: str, location: str, title: str) -> dict:
    return {"rule": rule, "severity": severity, "location": location, "title": title}


def _package_args(args: list[str]) -> list[str]:
    """Arguments that name a package: positionals plus the value of --from/--package/-p."""
    names, index = [], 0
    while index < len(args):
        arg = args[index]
        if arg in ("--from", "--package", "-p", "--with") and index + 1 < len(args):
            names.insert(0, args[index + 1])  # an explicit package source wins over the entry-point name
            index += 2
            continue
        if not arg.startswith("-") and arg not in ("dlx", "exec", "run", "tool"):
            names.append(arg)
        index += 1
    return names


def check_server(name: str, entry: dict, where: str, allowlist: dict | None) -> list[dict]:
    findings = []
    command = str(entry.get("command") or "")
    args = [str(a) for a in entry.get("args") or []] if isinstance(entry.get("args"), list) else []
    launcher = Path(command).name.lower()

    if launcher in ("npx", "bunx", "pnpm", "yarn"):
        packages = _package_args(args)[:1]
        if not packages or not EXACT_NPM.match(packages[0]):
            findings.append(_finding("unpinned-package", "HIGH", where,
                                     "npm package without an exact version: it can change after review"))
    elif launcher in ("uvx", "pipx", "uv"):
        candidates = [a for a in args if "==" in a][:1] or _package_args(args)[:1]
        if not candidates or not EXACT_PY.match(candidates[0]):
            findings.append(_finding("unpinned-package", "HIGH", where,
                                     "Python package without an exact version: it can change after review"))
    elif launcher in ("docker", "podman"):
        images = [a for a in args if "/" in a or ":" in a and not a.startswith("-") and "=" not in a]
        if images and not any("@sha256:" in image for image in images):
            findings.append(_finding("image-not-pinned-by-digest", "MEDIUM", where,
                                     "container image referenced by tag, not digest"))
        if "--privileged" in args or any(a.startswith("--network=host") or a == "host" for a in args):
            findings.append(_finding("privileged-container", "HIGH", where, "container runs privileged or on host network"))

    url = str(entry.get("url") or "")
    if url.lower().startswith("http://") and not LOOPBACK.match(url):
        findings.append(_finding("remote-server-without-tls", "HIGH", where, "remote MCP server over plain HTTP"))

    for section in ("env", "headers"):
        values = entry.get(section)
        for key, value in values.items() if isinstance(values, dict) else []:
            if SECRET_KEY.search(str(key)) and isinstance(value, str) and not REFERENCE.match(value.strip()):
                findings.append(_finding("inline-secret", "HIGH", where,
                                         f"{section}.{key} holds a literal value; use a runtime reference"))

    if allowlist is not None:
        approved = allowlist.get(name)
        if approved is None:
            findings.append(_finding("server-not-allow-listed", "HIGH", where, "MCP server was never reviewed"))
        elif approved.get("sha256") != canonical_hash(entry):
            findings.append(_finding("server-changed-since-review", "CRITICAL", where,
                                     "command, arguments or endpoint differ from the reviewed entry"))
    return findings


def scan(root: Path, allowlist_path: Path | None) -> dict:
    allowlist = None
    if allowlist_path is not None:
        data = json.loads(allowlist_path.read_text(encoding="utf-8"))
        allowlist = {s["name"]: s for s in data.get("servers", []) if isinstance(s, dict) and "name" in s}
    findings, scanned, servers = [], [], []
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root)
        if set(rel.parts) & SKIP_DIRS:
            continue
        if path.name not in CONFIG_NAMES and not (path.name == "mcp.json" or rel.as_posix().endswith((".cursor/mcp.json", ".vscode/mcp.json"))):
            continue
        scanned.append(rel.as_posix())
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            findings.append(_finding("unparseable-config", "HIGH", rel.as_posix(), "MCP config could not be parsed"))
            continue
        entries = config.get("mcpServers") or config.get("servers") if isinstance(config, dict) else None
        for name, entry in entries.items() if isinstance(entries, dict) else []:
            if not isinstance(entry, dict):
                continue
            servers.append({"name": name, "config": rel.as_posix(), "sha256": canonical_hash(entry)})
            findings += check_server(name, entry, f"{rel.as_posix()}:{name}", allowlist)
    return {"producer": "mcp-guard", "scanned": scanned, "servers": servers, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--allowlist", type=Path, help="reviewed servers: {servers: [{name, sha256}]}")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    allowlist = args.allowlist if args.allowlist and args.allowlist.is_file() else None
    report = scan(args.root.resolve(), allowlist)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"mcp-guard: {len(report['servers'])} servers, {len(report['findings'])} findings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
