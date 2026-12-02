# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""aisec-guard: an ExtMcp policy server for agentgateway.

agentgateway calls CheckRequest before a tools/call reaches the MCP server and CheckResponse after
it returns. This server:
  - request phase: denies tools listed in `deny_tools` (Cedar policies come in a later version);
  - response phase: screens every text the agent would read and scrubs the lines that carry an
    instruction (the kit's guards), returning a still-valid MCP result.
Fail closed: any internal error answers PERMISSION_DENIED, and agentgateway should run this
processor with failureMode: failClosed so an unreachable server also denies.

The audit log (one JSON line per decision on stdout) records decisions, counts and content hashes,
never the content itself.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import Callable
from concurrent import futures
from pathlib import Path

import grpc
from google.protobuf import json_format

from . import ext_mcp_pb2 as pb
from . import ext_mcp_pb2_grpc as pb_grpc
from .results import clean_tool_result

log = logging.getLogger("aisec_guard")
VERSION = "1.0.0"  # released with the kit: the same as the kit's VERSION file (a test keeps them equal)


def audit(event: str, **fields) -> None:
    """One audit line (JSON, sorted keys) on the log: decisions, counts and hashes, never content."""
    log.info(json.dumps({"ts": round(time.time(), 3), "event": event, **fields}, ensure_ascii=False, sort_keys=True))


def load_guards(guards_dir: str | None):
    """The kit's guards (screen, intent_guard) are plain modules; the image copies them alongside."""
    here = Path(__file__).resolve()
    candidates = [Path(guards_dir)] if guards_dir else [here.parents[1] / "guards", here.parents[3] / "guards"]
    for c in candidates:
        if (c / "screen.py").is_file():
            sys.path.insert(0, str(c))
            # Imported here: the guards' folder is only known at run time.
            import intent_guard
            import screen
            return screen, intent_guard
    raise SystemExit(f"guards not found in {[str(c) for c in candidates]}")


def flagger_from_config(config: dict, screen, intent_guard) -> Callable[[str, str], bool]:
    """flagged(text, service) -> bool, using screen() on the tool_result channel."""
    model = config["intent_model"]
    complete = intent_guard.ollama(model["name"], base_url=model.get("base_url", "http://127.0.0.1:11434"),
                                   timeout=int(model.get("timeout_s", 60)))
    scopes = config.get("scopes", {})
    default_scope = config.get("default_scope", ["Complete the user's request with the available tools"])

    def flagged(text: str, service: str) -> bool:
        """True when the text must not reach the agent; screen()'s review counts as flagged."""
        verdict = screen.screen(text, channel="tool_result", scope=scopes.get(service, default_scope), complete=complete)
        return verdict["decision"] != "allow"  # review counts as flagged: fail closed
    return flagged


class Guard(pb_grpc.ExtMcpServicer):
    """The ExtMcp policy server: agentgateway asks it before each tools/call (CheckRequest) and
    after it (CheckResponse). Every unexpected error denies."""
    def __init__(self, config: dict, flagged: Callable[[str, str], bool], scrub: Callable[..., dict]):
        self.config = config
        self.flagged = flagged
        self.scrub = scrub
        self.deny_tools = set(config.get("deny_tools", []))
        self.non_text = config.get("non_text", "pass")

    @staticmethod
    def _context(msg) -> dict:
        return json_format.MessageToDict(msg.metadata_context) if msg.HasField("metadata_context") else {}

    def _deny(self, result_type, reason: str):
        return result_type(error=pb.AuthorizationError(code=pb.AuthorizationError.PERMISSION_DENIED, reason=reason))

    def CheckRequest(self, request, context):  # name fixed by the gRPC service
        """Request phase: deny a tool in `deny_tools` (by name or service/name); pass the rest."""
        ctx = self._context(request)
        service = request.service_names[0] if request.service_names else ""
        try:
            if request.method == "tools/call" and request.HasField("mcp_request"):
                params = json.loads(request.mcp_request)
                tool = params.get("name", "")
                if tool in self.deny_tools or f"{service}/{tool}" in self.deny_tools:
                    audit("request.deny", service=service, tool=tool, reason="deny_tools", session=ctx.get("session"))
                    return self._deny(pb.McpRequestResult, f"aisec-guard: tool {tool!r} is not allowed")
            return pb.McpRequestResult(**{"pass": pb.Pass()})
        except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
            audit("request.error", service=service, method=request.method, error=type(exc).__name__)
            return self._deny(pb.McpRequestResult, "aisec-guard: request check failed")

    def CheckResponse(self, request, context):  # name fixed by the gRPC service
        """Response phase: clean the tool result (clean_tool_result) and pass it, send the cleaned
        copy, or deny when it cannot be checked."""
        ctx = self._context(request)
        service = request.service_names[0] if request.service_names else ""
        if request.method != "tools/call":
            return pb.McpResponseResult(**{"pass": pb.Pass()})
        started = time.monotonic()
        try:
            result = json.loads(request.mcp_response)
            cleaned, report = clean_tool_result(result, lambda t: self.flagged(t, service), self.scrub, self.non_text)
            decision = "pass" if cleaned is None else "mutated"
            audit("response." + decision, service=service, tool=ctx.get("tool"), session=ctx.get("session"),
                  ms=round((time.monotonic() - started) * 1000), **report)
            if cleaned is None:
                return pb.McpResponseResult(**{"pass": pb.Pass()})
            return pb.McpResponseResult(mutated=json.dumps(cleaned, ensure_ascii=False).encode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - fail closed: the agent gets nothing it was not cleared to read
            audit("response.error", service=service, tool=ctx.get("tool"), error=type(exc).__name__)
            return self._deny(pb.McpResponseResult, "aisec-guard: tool result could not be checked")


def serve(config: dict, guard: Guard, listen: str, workers: int = 4) -> tuple[grpc.Server, int]:
    """Start the gRPC server on `listen` and return it with the port it got; exit if it cannot bind."""
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers))
    pb_grpc.add_ExtMcpServicer_to_server(guard, server)
    port = server.add_insecure_port(listen)
    if port == 0:
        raise SystemExit(f"cannot listen on {listen}")
    server.start()
    audit("start", version=VERSION, listen=listen, port=port, intent_model=config.get("intent_model", {}).get("name"))
    return server, port
