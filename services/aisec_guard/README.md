# aisec-guard

MCP tool-call policy server for [agentgateway](https://agentgateway.dev) (ExtMcp, gRPC).
agentgateway sends every `tools/call` result here before the agent sees it; aisec-guard
checks every text the agent would read with the kit's guards (guards/screen.py: the encoding
guard, then the intent guard) and removes only the lines
that carry an instruction. The result stays a valid MCP result (strings in
`structuredContent` stay strings), so clients that validate output schemas keep working.

| Phase | What it does |
| --- | --- |
| request (`CheckRequest`) | denies tools in `deny_tools` (Cedar policies: next version) |
| response (`CheckResponse`) | screens and scrubs text, embedded resources and `structuredContent` |
| any error | `PERMISSION_DENIED`; run the processor with `failureMode: failClosed` |

The audit log (JSON lines on stdout) holds decisions, counts and content hashes, never content.

## Contract

`proto/ext_mcp.proto` is vendored from agentgateway at the commit of the pinned binary
(`proto/SOURCE.json`, checked by the tests against `config/binary-tools.json`). To update:
change both, then regenerate the stubs:

    python -m grpc_tools.protoc -Iproto --python_out=aisec_guard --grpc_python_out=aisec_guard proto/ext_mcp.proto
    sed -i 's/^import ext_mcp_pb2 as/from . import ext_mcp_pb2 as/' aisec_guard/ext_mcp_pb2_grpc.py

## Run

Needs [uv](https://docs.astral.sh/uv/) and Python 3.12. From this folder (`services/aisec_guard`):

    uv venv --python 3.12 ~/.venvs/aisec-guard
    uv pip install --python ~/.venvs/aisec-guard/bin/python --require-hashes -r requirements-guard-lock.txt
    ~/.venvs/aisec-guard/bin/python -m aisec_guard --config guard.example.json --guards-dir ../../guards

`guard.example.json`: intent model (local Ollama), per-server scopes, `deny_tools`, `non_text`.
Bind it to loopback or to the gateway's private network: the gRPC port is plaintext (h2c).

## Demo

`demo/`: a synthetic MCP server with a poisoned bill, an agentgateway config that sends
`tools/call` responses to aisec-guard (tool name passed as CEL metadata), and a client.

agentgateway is pinned by SHA-256 in the kit: `python3 ../../tools/install_binary.py agentgateway --dest ~/.venvs/aisec-guard/bin`. Then three terminals, from this folder:

    # 1. aisec-guard with a fake model (no GPU needed; the real one: the Run section above)
    ~/.venvs/aisec-guard/bin/python demo/fake_guard.py
    # 2. agentgateway, which starts the poisoned MCP server itself
    SESSION_KEY="$(openssl rand -hex 32)" PATH="$HOME/.venvs/aisec-guard/bin:$PATH" \
      agentgateway -f demo/agentgateway.yaml
    # 3. the client: it prints the clean bill, then the poisoned one with the instruction removed
    ~/.venvs/aisec-guard/bin/python demo/client.py

The client can end with an `anyio.ClosedResourceError` traceback when it closes the session; the
output above it is the result.

Give the gateway time to wait for the guard. agentgateway waits 10 seconds for a remote
processor and then treats it as down: with `failClosed`, the tool call is denied. With a real
intent model a clean result takes a few seconds, but a suspicious one takes several model calls to
find the lines to remove (17 to 39 seconds with qwen3:8b on a laptop GPU in our tests). Under the
default, every suspicious result is denied instead of cleaned. Set `requestTimeout` on the remote
processor above the slowest `ms` the guard logs with your model, as `demo/agentgateway.yaml` does:

    - kind: remote
      host: "127.0.0.1:9001"
      failureMode: failClosed
      policies:
        http:
          requestTimeout: 120s

Always set `SESSION_KEY`: without it agentgateway generates a session key and writes it into
the config file itself (`config.session.key`), which would then be committed. The kit's G1 gate
caught exactly that during development. In production, mount the config read-only and take
`SESSION_KEY` from the secret store.

## Tests

    ~/.venvs/aisec-guard/bin/python -m unittest discover -s tests

No model needed: result cleaning, the ExtMcp contract over real gRPC, fail-closed paths, audit log.
