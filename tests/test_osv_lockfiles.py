# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""OSV producer and adapter: lockfiles only, aliases counted once, fail closed."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "core"))
sys.path.insert(0, str(KIT / "producers"))

import gate_engine as ge  # noqa: E402
import osv_lockfiles  # noqa: E402

FAKE_OSV = textwrap.dedent("""\
    #!{python}
    import json, sys
    args = sys.argv[1:]
    out = args[args.index("--output-file") + 1]
    locks = [args[i + 1] for i, a in enumerate(args) if a == "-L"]
    open(out + ".args", "w").write(json.dumps(args))
    code = int(open(out + ".exit").read()) if __import__("os").path.exists(out + ".exit") else 0
    json.dump({{"results": [{{"source": {{"path": l.split(":", 1)[-1]}}, "packages": []}} for l in locks]}}, open(out, "w"))
    sys.exit(code)
""")


def vuln(vid: str, fixed: str | None = None, summary: str = "s") -> dict:
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": vid, "summary": summary, "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


class AdapterTests(unittest.TestCase):
    def report(self, vulns: list[dict], groups: list[dict], unlocked: list[str] | None = None) -> dict:
        return {"results": [{"packages": [{"package": {"name": "certifi", "version": "1", "ecosystem": "PyPI"},
                                            "vulnerabilities": vulns, "groups": groups}]}],
                "aisec": {"unlocked_manifests": unlocked or []}}

    def test_aliases_count_once(self) -> None:
        data = self.report([vuln("GHSA-x", "2"), vuln("PYSEC-x", "2")],
                           [{"ids": ["GHSA-x", "PYSEC-x"], "max_severity": "9.1"}])
        issues = ge.parse_osv(data, {})
        self.assertEqual(len(issues), 1)
        self.assertEqual((issues[0].rule, issues[0].severity), ("osv:GHSA-x", "CRITICAL"))
        self.assertIn("PYSEC-x", issues[0].title)

    def test_only_fixable_skips_groups_without_fix(self) -> None:
        data = self.report([vuln("GHSA-a"), vuln("GHSA-b", "3")],
                           [{"ids": ["GHSA-a"], "max_severity": "8"}, {"ids": ["GHSA-b"], "max_severity": "8"}])
        self.assertEqual([i.rule for i in ge.parse_osv(data, {"only_fixable": True})], ["osv:GHSA-b"])
        self.assertEqual(len(ge.parse_osv(data, {})), 2)

    def test_unlocked_manifest_is_a_high_issue(self) -> None:
        issues = ge.parse_osv(self.report([], [], ["web/package.json"]), {})
        self.assertEqual([(i.rule, i.severity, i.location) for i in issues],
                         [("osv:unlocked-manifest", "HIGH", "web/package.json")])


class ProducerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.osv = Path(self.tmp.name) / "osv-scanner"
        self.osv.write_text(FAKE_OSV.format(python=sys.executable))
        self.osv.chmod(self.osv.stat().st_mode | stat.S_IEXEC)
        self.out = Path(self.tmp.name) / "osv.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run_producer(self, *extra: str) -> int:
        return osv_lockfiles.main(["--root", str(self.root), "--out", str(self.out), "--osv", str(self.osv), *extra])

    def test_lockfiles_are_scanned_ranges_are_not(self) -> None:
        self.write("app/requirements.txt", "torch>=2.3\nrequests\n")
        self.write("app/requirements-lock.txt", "torch==2.13.0 \\\n    --hash=sha256:aa\nrequests==2.32.0\n")
        self.write("web/package.json", "{}")
        self.write("web/package-lock.json", "{}")
        self.write("tool/pyproject.toml", "[tool.ruff]\nline-length = 100\n")
        self.assertEqual(self.run_producer(), 0)
        args = json.loads(Path(str(self.out.with_suffix(".raw.json")) + ".args").read_text())
        self.assertIn("--no-resolve", args)
        locks = [args[i + 1] for i, a in enumerate(args) if a == "-L"]
        self.assertEqual(len(locks), 2)
        self.assertTrue(any(l.startswith("requirements.txt:") and l.endswith("requirements-lock.txt") for l in locks))
        self.assertTrue(any(l.endswith("web/package-lock.json") for l in locks))
        meta = json.loads(self.out.read_text())["aisec"]
        self.assertEqual(meta["unlocked_manifests"], [])

    def test_url_pinned_model_with_hash_keeps_the_file_a_lockfile(self) -> None:
        self.write("app/requirements.txt", "spacy>=3.8\n")
        self.write("app/requirements-lock.txt",
                   "spacy==3.8.7 \\\n    --hash=sha256:" + "a" * 64 + "\n"
                   "en-core-web-lg @ https://github.com/explosion/spacy-models/releases/download/"
                   "en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl \\\n    --hash=sha256:" + "b" * 64 + "\n")
        self.assertEqual(self.run_producer(), 0)
        meta = json.loads(self.out.read_text())["aisec"]
        self.assertEqual((meta["lockfiles"], meta["unlocked_manifests"]), (["app/requirements-lock.txt"], []))

    def test_url_without_hash_is_not_pinned(self) -> None:
        self.write("app/requirements.txt", "en-core-web-lg @ https://example.org/model.whl\n")
        self.assertEqual(self.run_producer(), 0)
        self.assertEqual(json.loads(self.out.read_text())["aisec"]["unlocked_manifests"], ["app/requirements.txt"])

    def test_manifest_without_lockfile_is_reported(self) -> None:
        self.write("svc/requirements.txt", "flask>=3\n")
        self.write("ui/package.json", "{}")
        self.write("lib/pyproject.toml", '[project]\nname = "x"\ndependencies = ["httpx>=0.27"]\n')
        self.assertEqual(self.run_producer(), 0)
        data = json.loads(self.out.read_text())
        self.assertEqual(sorted(data["aisec"]["unlocked_manifests"]),
                         ["lib/pyproject.toml", "svc/requirements.txt", "ui/package.json"])
        self.assertEqual(len(ge.parse_osv(data, {})), 3)

    def test_requirements_folders_setup_files_and_unauditable_manifests(self) -> None:
        """requirements/base.txt is a requirements file; setup.py installs install_requires; Maven and
        conda have no lockfile OSV reads offline: none of them may pass unaudited."""
        self.write("requirements/base.txt", "flask>=3\n")
        self.write("api/requirements/prod.txt", "flask==3.0.0\n")
        self.write("api/requirements/base.in", "flask\n")
        self.write("setup.py", "setup(install_requires=['httpx'])\n")
        self.write("tools/setup.py", "setup(name='t')\n")
        self.write("java/pom.xml", "<project/>\n")
        self.write("env/environment.yml", "name: x\n")
        self.assertEqual(self.run_producer(), 0)
        meta = json.loads(self.out.read_text())["aisec"]
        self.assertEqual(meta["lockfiles"], ["api/requirements/prod.txt"])
        self.assertEqual(meta["unlocked_manifests"],
                         ["env/environment.yml", "java/pom.xml", "requirements/base.txt", "setup.py"])

    def test_an_exclude_that_matches_everything_is_refused(self) -> None:
        self.write("requirements.txt", "flask>=3\n")
        for pattern in ("*", "?*", "[!.]*", "*/*,*"):  # judged by what they match, not how they are spelt
            with self.subTest(pattern=pattern), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.run_producer("--exclude", pattern), 2)
            self.assertFalse(self.out.exists())
        self.assertEqual(self.run_producer("--exclude", "*/fixtures/*,labs/*"), 0)  # ordinary exclusions still work

    def test_excluded_fixtures_are_ignored(self) -> None:
        self.write("fase6/fixtures/osv-offline-npm/package-lock.json", "{}")
        self.assertEqual(self.run_producer("--exclude", "*/fixtures/*"), 0)
        self.assertEqual(json.loads(self.out.read_text())["aisec"]["lockfiles"], [])

    def test_osv_error_exit_writes_no_evidence(self) -> None:
        self.write("requirements-lock.txt", "requests==2.32.0\n")
        Path(str(self.out.with_suffix(".raw.json")) + ".exit").write_text("127")
        with open(os.devnull, "w") as devnull, __import__("contextlib").redirect_stderr(devnull):
            self.assertEqual(self.run_producer(), 2)
        self.assertFalse(self.out.exists())

    def test_git_ignored_paths_are_not_scanned(self) -> None:
        self.write(".gitignore", ".venv/\n")
        self.write(".venv/lib/requirements-lock.txt", "requests==2.0.0\n")
        self.assertEqual(self.run_producer(), 0)
        self.assertEqual(json.loads(self.out.read_text())["aisec"]["lockfiles"], [])

    def test_not_a_git_repository_fails_closed(self) -> None:
        plain = Path(self.tmp.name) / "plain"
        plain.mkdir()
        with open(os.devnull, "w") as devnull, __import__("contextlib").redirect_stderr(devnull):
            code = osv_lockfiles.main(["--root", str(plain), "--out", str(self.out), "--osv", str(self.osv)])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
