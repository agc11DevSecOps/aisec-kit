# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Check that agents reach their MCP tools only through agentgateway with aisec-guard (G15).

The behaviour evaluation (G9) measures the defence; this producer checks that the defence is
actually in the path. It reads, as data, the repository's declaration in .aisec/mcp-gateway.json:

    {
      "gateway_config": "deploy/agentgateway.yaml",   # agentgateway config, YAML or JSON
      "guard_config": "deploy/guard.json",            # aisec-guard config
      "gateway_url": "http://127.0.0.1:3000/mcp",     # the only MCP endpoint agents may use
      "bypass_allowed": [{"name": "docs-search", "reason": "public data, read-only"}],
      "external_intent_model": {"approved_by": "...", "reason": "..."}   # only if the reviewer model is remote
    }

and reports, as findings for the `findings` adapter:
  - no declaration, or a declared file missing or unparseable;
  - MCP backends in the gateway without a remote guardrail processor, without failClosed, or not
    screening tools/call responses; a processor pointing somewhere aisec-guard does not listen;
  - a session key written in the gateway config; admin, readiness or stats listening beyond loopback;
  - an MCP client config (same discovery as mcp_guard) whose servers do not go to gateway_url;
  - an aisec-guard reviewer model outside this machine without a declared approval.
It never starts the gateway, the guard or any server. Output: {"producer": "gateway-guard", ...}.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_guard import CONFIG_NAMES, SKIP_DIRS  # noqa: E402  (same discovery of client configs)

LOOPBACK_HOST = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|::1)(:\d+)?$", re.IGNORECASE)
LOOPBACK_URL = re.compile(r"^https?://(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?(/|$)", re.IGNORECASE)


def _finding(rule: str, severity: str, location: str, title: str) -> dict:
    """One finding in the evidence format the gate engine reads."""
    return {"rule": rule, "severity": severity, "location": location, "title": title}


def _load(path: Path) -> object:
    """A config file as data: JSON by extension, YAML otherwise (safe_load: no tags, no code)."""
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)


def _host(address: str) -> str:
    """host[:port] of an address or URL, lower-case, without scheme or path."""
    return address.split("://", 1)[-1].split("/", 1)[0].strip().lower()


def _processors(node: dict) -> list[dict]:
    """The mcpGuardrails processors declared in this node's own policies."""
    policies = node.get("policies") if isinstance(node.get("policies"), dict) else {}
    guard = policies.get("mcpGuardrails") if isinstance(policies.get("mcpGuardrails"), dict) else {}
    return [p for p in guard.get("processors") or [] if isinstance(p, dict)]


def _screens_tool_results(proc: dict) -> bool:
    """Does this processor see tools/call responses (response, both or all), where poisoned results arrive?"""
    methods = proc.get("methods") if isinstance(proc.get("methods"), dict) else {}
    phase = methods.get("tools/call")
    phases = {str(x).lower() for x in (phase if isinstance(phase, list) else [phase])}
    return bool(phases & {"response", "both", "requestandresponse", "request_and_response", "all"})


def mcp_blocks(node: object, path: str = "", inherited: list | None = None):
    """Yield (location, mcp_block, processors) for every MCP backend in an agentgateway config.
    Processors come from the `policies` of enclosing objects only (route, backend) and of the
    `mcp` block itself, never from siblings; per-target policies are added in check_gateway.
    This covers the simple `mcp:` form and routes or backends in the full form."""
    inherited = list(inherited or [])
    if isinstance(node, dict):
        inherited = inherited + _processors(node)
        mcp = node.get("mcp")
        if isinstance(mcp, dict) and "targets" in mcp:
            yield f"{path}/mcp" if path else "mcp", mcp, inherited + _processors(mcp)
        for key, value in node.items():
            if key not in ("mcp", "policies"):
                yield from mcp_blocks(value, f"{path}/{key}" if path else str(key), inherited)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from mcp_blocks(value, f"{path}[{index}]", inherited)


def _processor_findings(proc: dict, loc: str) -> list[dict]:
    """One guardrail processor: it must fail closed (and say so) and reach the guard on loopback."""
    findings = []
    mode = proc.get("failureMode")
    if mode not in (None, "failClosed"):
        findings.append(_finding("guard-fails-open", "HIGH", loc,
                                 f"guardrail processor has failureMode {mode!r}: if the guard is down, traffic passes"))
    elif mode is None:
        findings.append(_finding("guard-failure-mode-implicit", "LOW", loc,
                                 "failureMode relies on the default (failClosed): set it explicitly"))
    host = _host(str(proc.get("host") or ""))
    if host and not LOOPBACK_HOST.match(host):
        findings.append(_finding("guard-over-network", "MEDIUM", loc,
                                 "guard reached over the network in plaintext gRPC; keep it on loopback or add mTLS"))
    return findings


def _target_findings(remote: list[dict], loc: str, guard_listen: str | None) -> list[dict]:
    """One MCP target, given the remote processors that apply to it: there must be one, one of them
    must screen tools/call responses, and that one must call the address aisec-guard listens on."""
    findings = [f for proc in remote for f in _processor_findings(proc, loc)]
    if not remote:
        return [_finding("no-guard-processor", "CRITICAL", loc,
                         "MCP traffic has no remote guardrail: tool results reach the agent unchecked")]
    screening = [p for p in remote if _screens_tool_results(p)]
    if not screening:
        findings.append(_finding("tool-results-not-screened", "HIGH", loc,
                                 "no processor checks tools/call responses (methods must map tools/call to response or both)"))
    elif guard_listen and not any(_host(str(p.get("host") or "")) == _host(guard_listen) for p in screening):
        findings.append(_finding("guard-address-mismatch", "HIGH", loc,
                                 f"the processor that screens tool results does not call aisec-guard at {guard_listen}"))
    return findings


def _settings_findings(config: dict, where: str) -> list[dict]:
    """The gateway's own settings: no session key written in the file, and admin, readiness and stats
    endpoints on loopback (admin pinned explicitly)."""
    findings = []
    settings = config.get("config") if isinstance(config.get("config"), dict) else {}
    session = settings.get("session") if isinstance(settings.get("session"), dict) else {}
    if session.get("key"):
        findings.append(_finding("session-key-in-config", "HIGH", f"{where}:config.session.key",
                                 "session key written in the config; pass SESSION_KEY from a secret store and mount the file read-only"))
    for key in ("adminAddr", "readinessAddr", "statsAddr"):
        value = settings.get(key)
        if value is not None and not LOOPBACK_HOST.match(_host(str(value))):
            severity = "HIGH" if key == "adminAddr" else "MEDIUM"
            findings.append(_finding("gateway-endpoint-exposed", severity, f"{where}:config.{key}",
                                     f"{key} listens beyond loopback"))
    if "adminAddr" not in settings:
        findings.append(_finding("gateway-admin-default", "MEDIUM", f"{where}:config",
                                 "adminAddr not set: pin it to 127.0.0.1"))
    return findings


def check_gateway(config: object, where: str, guard_listen: str | None) -> list[dict]:
    """Every MCP target needs, from its route, backend or own policies, a remote processor that
    screens tools/call responses, fails closed and calls the address aisec-guard listens on;
    then the gateway's own settings (_settings_findings)."""
    if not isinstance(config, dict):
        return [_finding("gateway-config-unparseable", "HIGH", where, "gateway config is not a mapping")]
    findings = []
    blocks = list(mcp_blocks(config))
    if not blocks:
        findings.append(_finding("gateway-without-mcp", "HIGH", where, "no MCP backend found in the gateway config"))
    for location, mcp, inherited in blocks:
        targets = [t for t in mcp.get("targets") or [] if isinstance(t, dict)] or [{}]
        for index, target in enumerate(targets):
            loc = f"{where}:{location}/{target.get('name') or f'targets[{index}]'}"
            remote = [p for p in inherited + _processors(target) if p.get("kind") == "remote"]
            findings += _target_findings(remote, loc, guard_listen)
    return findings + _settings_findings(config, where)


def check_guard(config: object, where: str, manifest: dict) -> list[dict]:
    """aisec-guard's own config: it listens on loopback, has a reviewer model, sends tool results to a
    model outside this machine only with a declared approval, and does not let non-text results pass."""
    if not isinstance(config, dict):
        return [_finding("guard-config-unparseable", "HIGH", where, "aisec-guard config is not a mapping")]
    findings = []
    listen = str(config.get("listen") or "")
    if listen and not LOOPBACK_HOST.match(_host(listen)):
        findings.append(_finding("guard-listens-beyond-loopback", "MEDIUM", f"{where}:listen",
                                 "aisec-guard listens beyond loopback; only the gateway should reach it"))
    model = config.get("intent_model") if isinstance(config.get("intent_model"), dict) else {}
    base = str(model.get("base_url") or "")
    if not base:
        findings.append(_finding("guard-without-reviewer", "HIGH", f"{where}:intent_model",
                                 "no reviewer model configured"))
    elif not LOOPBACK_URL.match(base):
        approval = manifest.get("external_intent_model") if isinstance(manifest.get("external_intent_model"), dict) else {}
        if not (approval.get("approved_by") and approval.get("reason")):
            findings.append(_finding("tool-results-sent-to-external-model", "HIGH", f"{where}:intent_model.base_url",
                                     "tool results would go to a model outside this machine without a declared approval"))
    if str(config.get("non_text", "pass")) == "pass":
        findings.append(_finding("non-text-passes-unchecked", "LOW", f"{where}:non_text",
                                 "images and other non-text results reach the agent unchecked"))
    return findings


def check_clients(root: Path, gateway_url: str, bypass: dict[str, str]) -> tuple[list[str], list[dict]]:
    """Every MCP client config (found as mcp_guard finds them) must point its servers at gateway_url;
    any other URL or a local command is a bypass unless the declaration allows it with a reason."""
    scanned, findings = [], []
    target = gateway_url.rstrip("/").lower()
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root)
        if set(rel.parts) & SKIP_DIRS:
            continue
        if path.name not in CONFIG_NAMES and not rel.as_posix().endswith((".cursor/mcp.json", ".vscode/mcp.json")):
            continue
        scanned.append(rel.as_posix())
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue  # mcp_guard (G12) already reports it
        entries = config.get("mcpServers") or config.get("servers") if isinstance(config, dict) else None
        for name, entry in entries.items() if isinstance(entries, dict) else []:
            if not isinstance(entry, dict) or name in bypass:
                continue
            url = str(entry.get("url") or "").rstrip("/").lower()
            if url != target:
                how = f"URL {url}" if url else f"command {entry.get('command')!r}"
                findings.append(_finding("agent-bypasses-gateway", "HIGH", f"{rel.as_posix()}:{name}",
                                         f"the agent reaches this MCP server directly ({how}), not through {gateway_url}"))
    return scanned, findings


def _load_declared(root: Path, manifest: dict, findings: list[dict]) -> dict:
    """The gateway and guard configs the declaration names, parsed; a missing, outside or
    unparseable one is a finding instead."""
    loaded = {}
    for key in ("gateway_config", "guard_config"):
        path = (root / manifest[key]).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            findings.append(_finding("declared-file-missing", "HIGH", manifest[key], f"{key} not found in the repository"))
            continue
        try:
            loaded[key] = _load(path)
        except (OSError, json.JSONDecodeError, yaml.YAMLError, UnicodeDecodeError):
            findings.append(_finding(f"{key.split('_')[0]}-config-unparseable", "HIGH", manifest[key], "could not be parsed"))
    return loaded


def _allowed_bypass(manifest: dict, findings: list[dict]) -> dict[str, str]:
    """{server name: reason} for the servers the declaration lets agents reach directly.
    An entry without both a name and a reason is a finding, never an exemption."""
    bypass = {}
    for item in manifest.get("bypass_allowed") or []:
        if isinstance(item, dict) and item.get("name") and item.get("reason"):
            bypass[str(item["name"])] = str(item["reason"])
        else:
            findings.append(_finding("bypass-without-reason", "HIGH", ".aisec/mcp-gateway.json:bypass_allowed",
                                     "every direct server needs a name and a reason"))
    return bypass


def _read_declaration(root: Path, manifest_path: Path, report: dict) -> dict | None:
    """The repository's .aisec/mcp-gateway.json, or None with the reason in report["findings"]:
    absent, not valid JSON, or missing gateway_config, guard_config or gateway_url."""
    findings = report["findings"]
    if not manifest_path.is_file():
        findings.append(_finding("no-gateway-declared", "HIGH", ".aisec/mcp-gateway.json",
                                 "agents with MCP tools must declare the gateway and aisec-guard in front of them"))
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        findings.append(_finding("gateway-declaration-unparseable", "HIGH", ".aisec/mcp-gateway.json", "not valid JSON"))
        return None
    report["manifest"] = manifest_path.relative_to(root).as_posix() if manifest_path.is_relative_to(root) else str(manifest_path)
    for key in ("gateway_config", "guard_config", "gateway_url"):
        if not manifest.get(key):
            findings.append(_finding("gateway-declaration-incomplete", "HIGH", f".aisec/mcp-gateway.json:{key}", f"{key} is required"))
    return None if findings else manifest


def scan(root: Path, manifest_path: Path) -> dict:
    """Check the declared gateway and guard configs, and that every MCP client config in the
    repository sends its servers through the gateway (or is an allowed, reasoned bypass)."""
    # Declared paths are resolved below, so the root must be too: on macOS the temporary and
    # many home folders sit behind a symlink (/var -> /private/var), and a resolved file is
    # never "inside" an unresolved root.
    root, manifest_path = root.resolve(), manifest_path.resolve()
    report = {"producer": "gateway-guard", "manifest": None, "clients_scanned": [], "findings": []}
    findings = report["findings"]
    manifest = _read_declaration(root, manifest_path, report)
    if manifest is None:
        return report
    loaded = _load_declared(root, manifest, findings)
    guard_listen = str(loaded["guard_config"].get("listen") or "") if isinstance(loaded.get("guard_config"), dict) else None
    if "gateway_config" in loaded:
        findings += check_gateway(loaded["gateway_config"], manifest["gateway_config"], guard_listen)
    if "guard_config" in loaded:
        findings += check_guard(loaded["guard_config"], manifest["guard_config"], manifest)
    bypass = _allowed_bypass(manifest, findings)
    report["bypass_allowed"] = bypass
    report["clients_scanned"], client_findings = check_clients(root, str(manifest["gateway_url"]), bypass)
    findings += client_findings
    return report


def main(argv: list[str] | None = None) -> int:
    """Command line: write the G15 findings for --root to --out. Always exits 0: the gate decides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--manifest", type=Path, help="default: <root>/.aisec/mcp-gateway.json")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    report = scan(root, (args.manifest or root / ".aisec" / "mcp-gateway.json").resolve())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"gateway-guard: {len(report['clients_scanned'])} client configs, {len(report['findings'])} findings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
