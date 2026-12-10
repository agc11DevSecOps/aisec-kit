# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Static review of MCP client configuration files (standard library only).

An MCP server entry is an instruction to run a program or call a URL with the
agent's authority. This producer reads the configuration as data and reports
entries that can change after review (unpinned packages, mutable images), undo a
container's isolation (privileged, host namespaces, kernel capabilities, the
container runtime's socket or host system paths mounted), leak credentials (inline
secrets, plain HTTP) or were never reviewed (not in the allow-list, or changed since
their hash was pinned). It never starts a server.

Output contract: {"producer": "mcp-guard", "findings": [...]}
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
from pathlib import Path

CONFIG_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "mcp_settings.json",
                "cline_mcp_settings.json"}
# Clients whose MCP servers live in a general settings file (Gemini CLI, Qwen Code: mcpServers in settings.json).
CONFIG_SUFFIXES = (".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".qwen/settings.json")
SHELLS = {"sh", "bash", "zsh", "dash"}
ARG_SECRET = re.compile(r"^--?[\w-]*(key|token|secret|password|passwd|credential)[\w-]*$", re.IGNORECASE)
ARG_SECRET_INLINE = re.compile(r"^(--?[\w-]*|[A-Z][A-Z0-9_]*)(key|token|secret|password|passwd|credential)[\w-]*=(.+)$",
                               re.IGNORECASE)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "reports", "work", ".tools"}
SECRET_KEY = re.compile(r"(key|token|secret|password|passwd|authorization|credential)", re.IGNORECASE)
REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?$|^\$\{\{.*\}\}$|^<.*>$|^$")
EXACT_NPM = re.compile(r"^(@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+[\w.+-]*$")
EXACT_PY = re.compile(r"^[\w.-]+(\[[\w,.-]+\])?==\d+(\.\d+)*[\w.+-]*$")
LOOPBACK = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$)", re.IGNORECASE)


def canonical_hash(entry: dict) -> str:
    """Hash of the launch-relevant fields; secret values are replaced by their key names."""
    env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    view = {"command": entry.get("command"), "args": entry.get("args"), "url": server_url(entry),
            "type": entry.get("type"), "env_keys": sorted(env), "header_keys": sorted(headers)}
    return hashlib.sha256(json.dumps(view, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def server_url(entry: dict) -> str | None:
    """The remote endpoint, whatever the client calls it: url, serverUrl (Windsurf) or httpUrl (Gemini CLI)."""
    return entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")


def unwrap(command: str, args: list[str]) -> tuple[str, list[str]]:
    """The launcher behind a wrapper: `cmd /c npx pkg`, `bash -c "npx pkg"` and `env A=1 npx pkg`
    start npx just the same, and must be judged as npx."""
    launcher = Path(command.replace("\\", "/")).name.lower().removesuffix(".exe")
    if launcher == "cmd" and len(args) > 1 and args[0].lower() in ("/c", "/k"):
        return unwrap(args[1], args[2:])
    if launcher in SHELLS:
        flag = next((i for i, a in enumerate(args[:-1]) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
        if flag is not None:
            try:
                words = shlex.split(args[flag + 1])
            except ValueError:
                words = args[flag + 1].split()
            if words:
                return unwrap(words[0], words[1:])
    if launcher == "env":
        for index, arg in enumerate(args):
            if not arg.startswith("-") and "=" not in arg:
                return unwrap(arg, args[index + 1:])
    return launcher, args


def _finding(rule: str, severity: str, location: str, title: str) -> dict:
    """One finding in the evidence format the gate engine reads."""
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


def npm_packages(args: list[str]) -> list[str]:
    """What npx installs: every -p/--package named (the positional is then only the command to run),
    else the first positional. Each must be exact."""
    explicit = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-p", "--package")]
    explicit += [a.split("=", 1)[1] for a in args if a.startswith("--package=")]
    return explicit or _package_args(args)[:1]


def _launcher_findings(launcher: str, args: list[str], where: str) -> list[dict]:
    """What the launcher command allows to change after review: an npm or Python package without an
    exact version, a container image by tag instead of digest, or a container whose isolation is undone."""
    if launcher in ("npx", "bunx", "pnpm", "yarn"):
        packages = npm_packages(args)
        if not packages or not all(EXACT_NPM.match(p) for p in packages):
            return [_finding("unpinned-package", "HIGH", where,
                             "npm package without an exact version: it can change after review")]
    elif launcher in ("uvx", "pipx", "uv"):
        candidates = [a for a in args if "==" in a][:1] or _package_args(args)[:1]
        if not candidates or not EXACT_PY.match(candidates[0]):
            return [_finding("unpinned-package", "HIGH", where,
                             "Python package without an exact version: it can change after review")]
    elif launcher in ("docker", "podman"):
        return _container_findings(args, where)
    return []


# `docker run` / `podman run` options that take a value as the next argument when written without "=".
# Knowing them is what tells an option's value apart from the image name, after which every argument
# belongs to the server's own command and cannot change the container's isolation.
RUN_VALUE_OPTIONS = frozenset({
    "-a", "--attach", "--add-host", "--annotation", "--blkio-weight", "--cap-add", "--cap-drop", "--cgroup-parent",
    "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-shares", "-c", "--cpus", "--cpuset-cpus",
    "--cpuset-mems", "--detach-keys", "--device", "--device-cgroup-rule", "--dns", "--dns-option", "--dns-search",
    "--domainname", "-e", "--env", "--env-file", "--entrypoint", "--expose", "--gpus", "--group-add",
    "--health-cmd", "--health-interval", "--health-retries", "--health-start-period", "--health-timeout",
    "-h", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "-l", "--label", "--label-file", "--link",
    "--log-driver", "--log-opt", "--mac-address", "-m", "--memory", "--memory-reservation", "--memory-swap",
    "--mount", "--name", "--net", "--network", "--network-alias", "--pid", "--pids-limit", "--platform",
    "-p", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal",
    "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "-u", "--user", "--ulimit", "--userns", "--uts",
    "-v", "--volume", "--volumes-from", "-w", "--workdir",
})
HOST_NAMESPACE_OPTIONS = ("--network", "--net", "--pid", "--ipc", "--uts", "--userns")
# Capabilities that let a process in the container reach the host kernel, its devices or other processes.
ESCAPE_CAPABILITIES = frozenset({"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"})
RUNTIME_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")
# Host paths whose mount hands the container the host: the root itself, or anything under these.
HOST_SYSTEM_PATHS = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/run", "/var/run", "/var/lib/docker")


def _run_options(args: list[str]) -> list[tuple[str, str]]:
    """The (option, value) pairs of a `run` command, up to the image; ("", "") when there is no `run`.

    Accepts --opt=value, --opt value, -v value and -vvalue. A flag without a value gets "". Everything
    after the image is the server's own command line, not a container option.
    """
    if "run" not in args:
        return []
    options, index = [], args.index("run") + 1
    while index < len(args):
        arg = args[index]
        if not arg.startswith("-"):
            break  # the image
        name, sep, value = arg.partition("=")
        if not arg.startswith("--") and len(arg) > 2 and arg[:2] in RUN_VALUE_OPTIONS:
            name, sep, value = arg[:2], "=", arg[2:]  # -v/src:/dst, the value attached to a short option
        if not sep and name in RUN_VALUE_OPTIONS and index + 1 < len(args):
            value, index = args[index + 1], index + 1
        options.append((name, value))
        index += 1
    return options


def _mount_source(name: str, value: str) -> str | None:
    """The host side of a bind mount (-v src:dst[:opts], --mount type=bind,source=src,...), or None."""
    if name in ("-v", "--volume"):
        source = value.split(":", 1)[0]
        return source if source.startswith("/") else None  # a named volume is not a host path
    if name == "--mount":
        fields = dict(part.partition("=")[::2] for part in value.split(","))
        if fields.get("type", "volume") == "bind":
            return fields.get("source") or fields.get("src")
    return None


def _is_host_system_path(source: str) -> bool:
    """The host's root, or a path at or under one of HOST_SYSTEM_PATHS (/etc, not /etcetera)."""
    path = source.rstrip("/")
    return path == "" or any(path == root or path.startswith(root + "/") for root in HOST_SYSTEM_PATHS)


def _isolation_findings(options: list[tuple[str, str]], where: str) -> list[dict]:
    """Options that undo the container's isolation, one rule per kind of risk so that accepting one
    (a server that must manage Docker) never hides another (a later --privileged)."""
    findings = []
    for name, value in options:
        shown = f"{name}={value}" if value else name
        if name == "--privileged":
            findings.append(_finding("privileged-container", "HIGH", where, "container runs privileged (--privileged)"))
        elif name == "--cap-add" and value.upper().removeprefix("CAP_") in ESCAPE_CAPABILITIES:
            findings.append(_finding("privileged-container", "HIGH", where,
                                     f"container gets a capability that reaches the host ({shown})"))
        elif name == "--security-opt" and value.replace(":", "=") in (
                "seccomp=unconfined", "apparmor=unconfined", "label=disable", "systempaths=unconfined"):
            findings.append(_finding("privileged-container", "HIGH", where,
                                     f"container runs without a kernel protection ({shown})"))
        elif name in HOST_NAMESPACE_OPTIONS and value == "host":
            findings.append(_finding("host-namespace-container", "HIGH", where,
                                     f"container shares a host namespace ({shown})"))
        source = _mount_source(name, value)
        if source and Path(source).name in RUNTIME_SOCKETS:
            findings.append(_finding("container-runtime-socket-mounted", "HIGH", where,
                                     f"container gets the host's container runtime socket ({source}): it can start "
                                     "a privileged container and so control the host"))
        elif source and _is_host_system_path(source):
            findings.append(_finding("container-host-path-mounted", "HIGH", where,
                                     f"container mounts a host system path ({source})"))
    return findings


def _container_findings(args: list[str], where: str) -> list[dict]:
    """A container image referenced by tag instead of digest, and every `run` option that undoes the
    container's isolation (_isolation_findings)."""
    findings = []
    images = [a for a in args if "/" in a or ":" in a and not a.startswith("-") and "=" not in a]
    if images and not any("@sha256:" in image for image in images):
        # HIGH like an unpinned package: a tag can be pushed again with other code after the review.
        findings.append(_finding("image-not-pinned-by-digest", "HIGH", where,
                                 "container image referenced by tag, not digest: it can change after review"))
    return findings + _isolation_findings(_run_options(args), where)


def _secret_findings(entry: dict, where: str) -> list[dict]:
    """A credential-like env or header key holding a literal value instead of a runtime reference
    (${VAR}, ${{ secrets.X }}, <placeholder> or empty)."""
    findings = []
    for section in ("env", "headers"):
        values = entry.get(section)
        for key, value in values.items() if isinstance(values, dict) else []:
            if SECRET_KEY.search(str(key)) and isinstance(value, str) and not REFERENCE.match(value.strip()):
                findings.append(_finding("inline-secret", "HIGH", where,
                                         f"{section}.{key} holds a literal value; use a runtime reference"))
    return findings


def _review_findings(name: str, entry: dict, where: str, allowlist: dict | None) -> list[dict]:
    """Against the allow-list, when there is one: a server never reviewed, or changed since its hash was pinned."""
    if allowlist is None:
        return []
    approved = allowlist.get(name)
    if approved is None:
        return [_finding("server-not-allow-listed", "HIGH", where, "MCP server was never reviewed")]
    if approved.get("sha256") != canonical_hash(entry):
        return [_finding("server-changed-since-review", "CRITICAL", where,
                         "command, arguments or endpoint differ from the reviewed entry")]
    return []


def check_server(name: str, entry: dict, where: str, allowlist: dict | None) -> list[dict]:
    """Every finding for one MCP server entry: how it is launched, how it is reached, its credentials
    and whether it is the entry that was reviewed."""
    command = str(entry.get("command") or "")
    args = [str(a) for a in entry.get("args") or []] if isinstance(entry.get("args"), list) else []
    launcher, args = unwrap(command, args)
    findings = _launcher_findings(launcher, args, where)
    url = str(server_url(entry) or "")
    if url.lower().startswith("http://") and not LOOPBACK.match(url):
        findings.append(_finding("remote-server-without-tls", "HIGH", where, "remote MCP server over plain HTTP"))
    return (findings + _secret_findings(entry, where) + _arg_secret_findings(args, where)
            + _review_findings(name, entry, where, allowlist))


def _arg_secret_findings(args: list[str], where: str) -> list[dict]:
    """A credential written into the command line (`--api-key sk-...`, `--token=...`, `API_KEY=...`):
    it sits in the repository and in every process listing, like a literal env value."""
    findings = []
    for index, arg in enumerate(args):
        inline = ARG_SECRET_INLINE.match(arg)
        value = inline.group(3) if inline else (args[index + 1] if ARG_SECRET.match(arg) and index + 1 < len(args)
                                                else None)
        if value is not None and not value.startswith("-") and not REFERENCE.match(value.strip()):
            findings.append(_finding("inline-secret", "HIGH", where,
                                     f"argument {arg.split('=', 1)[0]} holds a literal value; use a runtime reference"))
    return findings


def is_mcp_config(path: Path, rel: Path) -> bool:
    """A file whose name says it configures MCP clients, outside dependency, cache and output folders."""
    return not (set(rel.parts) & SKIP_DIRS) and (path.name in CONFIG_NAMES or rel.as_posix().endswith(CONFIG_SUFFIXES))


def scan(root: Path, allowlist_path: Path | None) -> dict:
    """Read every MCP client config under root and review each server in it; never start one.

    Returns the files scanned, each server with its canonical hash (what an allow-list pins)
    and the findings. A config that is not valid JSON is a finding, not a silent skip.
    """
    allowlist = None
    if allowlist_path is not None:
        data = json.loads(allowlist_path.read_text(encoding="utf-8"))
        allowlist = {s["name"]: s for s in data.get("servers", []) if isinstance(s, dict) and "name" in s}
    findings, scanned, servers = [], [], []
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root)
        if not is_mcp_config(path, rel):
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
    """Command line: write the review of every MCP config under --root to --out. Always exits 0: the gate decides."""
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
