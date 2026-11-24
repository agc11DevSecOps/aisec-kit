# Contributing

aisec-kit is maintained by Alberto Galán (Neocupsec). Thank you for helping. Three rules keep the kit trustworthy:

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

Security problems: see SECURITY.md, not the issue tracker.
