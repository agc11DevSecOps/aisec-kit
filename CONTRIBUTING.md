# Contributing

aisec-kit is maintained by Alberto Galán (Neocupsec). Thank you for helping. Five rules keep the kit trustworthy:

1. **Sign off every commit** (Developer Certificate of Origin, https://developercertificate.org):
   `git commit -s`. The line `Signed-off-by: Your Name <you@example.com>` certifies that you
   wrote the change or have the right to submit it under the project's license (Apache-2.0).
   CI refuses a pull request with an unsigned commit.
2. **Every change passes the kit on itself.** Run `python -m unittest discover -s tests` and
   `python aisec.py run --stage pr` before pushing; CI runs both. A gate is never weakened to
   make a change pass: fix the cause, or register an exception with an owner, a reason and an
   expiry date.
3. **New source files carry the SPDX header** (`python tools/spdx_headers.py --apply`); third-party files keep their own notices.
4. **Pin what you add.** Python packages go into a lock file with hashes; binaries into
   `config/binary-tools.json` with their SHA-256; GitHub actions by commit SHA. Third-party
   rules or data need a compatible license and an entry in NOTICE.
5. **Keep the architecture true.** A change to a gate, a stage, a port, a pinned tool, a
   platform or a network call updates docs/ARCHITECTURE.md in the same pull request.
   `tests/test_architecture_doc.py` compares the document with the configuration and fails
   when they disagree; extend it when you add something the document describes. A new file
   gets its line in docs/INVENTORY.md (what it is for, what uses it, what tests it):
   `tests/test_inventory.py` fails on a file nobody listed.

Before a pull request, `python tools/quality.py --enforce` checks test coverage (at least 85%),
docstrings (100%), complexity per function (at most 15) and lint (ruff, 0) on the kit's own code
(install `requirements-dev-lock.txt` first). CI runs the same check on every pull request and fails
when a change lowers any of them.

Branches: open pull requests against `develop`. Every change is proven there, by the full CI run
that a push to `develop` starts, before `develop` is merged into `main` and released. `main` only
receives `develop` (and urgent security fixes), and every release is a signed tag on `main`.

Security problems: see SECURITY.md, not the issue tracker.
