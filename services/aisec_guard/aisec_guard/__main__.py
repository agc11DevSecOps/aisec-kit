# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""python -m aisec_guard --config guard.json [--listen 127.0.0.1:9001]"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading

from .server import Guard, flagger_from_config, load_guards, serve


def main(argv: list[str] | None = None) -> int:
    """Command line: load the config and the kit's guards, serve until SIGINT or SIGTERM, then stop
    gracefully (5 s for calls in flight)."""
    ap = argparse.ArgumentParser(prog="aisec_guard", description=__doc__)
    ap.add_argument("--config", required=True, help="JSON configuration file")
    ap.add_argument("--listen", default=None, help="host:port (default: config 'listen' or 127.0.0.1:9001)")
    ap.add_argument("--guards-dir", default=None, help="directory holding screen.py and intent_guard.py")
    args = ap.parse_args(argv)
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
    with open(args.config, encoding="utf-8") as f:
        config = json.load(f)
    screen, intent_guard = load_guards(args.guards_dir or config.get("guards_dir"))
    guard = Guard(config, flagger_from_config(config, screen, intent_guard), screen.scrub)
    server, _port = serve(config, guard, args.listen or config.get("listen", "127.0.0.1:9001"), int(config.get("workers", 4)))
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    server.stop(grace=5).wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
