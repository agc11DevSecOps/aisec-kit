# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G2 SAST: Opengrep engine, the kit's own AI rules, vendored GitLab rules, and no Semgrep in the tools lock."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))

import vendor_sast_rules  # noqa: E402

RULES = KIT / "rules" / "sast"
FIXTURE = KIT / "tests" / "fixtures" / "sast" / "ai_cases.py"
OPENGREP = shutil.which("opengrep")


def expectations(path: Path) -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    """`# ruleid: X` / `# ok: X` annotate the next line."""
    must, must_not = set(), set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        found = re.search(r"#\s*(ruleid|ok):\s*([\w-]+)", line)
        if found:
            (must if found.group(1) == "ruleid" else must_not).add((found.group(2), number + 1))
    return must, must_not


@unittest.skipIf(OPENGREP is None, "opengrep not on PATH (python3 tools/install_binary.py opengrep --dest ...)")
class OwnRulesTests(unittest.TestCase):
    def test_rules_fire_exactly_where_annotated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Copied out of tests/, which Opengrep ignores by default.
            target = Path(tmp) / "ai_cases.py"
            shutil.copy(FIXTURE, target)
            out = subprocess.run([OPENGREP, "scan", "--quiet", "--json", "--config", str(RULES / "aisec"), str(target)],
                                 capture_output=True, text=True, check=False, timeout=300)
        report = json.loads(out.stdout)
        self.assertEqual(report["errors"], [])
        got = {(r["check_id"].split(".")[-1], r["start"]["line"]) for r in report["results"]}
        must, must_not = expectations(FIXTURE)
        self.assertEqual(must - got, set(), "rules that should have fired")
        self.assertEqual(must_not & got, set(), "false positives on ok: lines")
        unannotated = {g for g in got if g not in must}
        self.assertEqual(unannotated, set(), "findings on lines without an annotation")


class VendoredRulesTests(unittest.TestCase):
    def test_vendored_files_match_their_manifest(self) -> None:
        root = RULES / "gitlab"
        if not root.is_dir():
            self.skipTest("rules/sast/gitlab not vendored yet")
        manifest = json.loads((root / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["license"], "MIT")
        self.assertRegex(manifest["revision"], r"^[0-9a-f]{40}$")
        license_file = root / "LICENSE"
        self.assertTrue(license_file.is_file(), "MIT requires the rules' LICENSE next to them: run tools/vendor_sast_rules.py again")
        self.assertEqual(hashlib.sha256(license_file.read_bytes()).hexdigest(), manifest["license_file"]["sha256"])
        self.assertIn("Permission is hereby granted", license_file.read_text(encoding="utf-8"))
        on_disk = {p.relative_to(root).as_posix() for p in root.rglob("*")
                   if p.is_file() and p.relative_to(root).as_posix() not in ("SOURCE.json", "LICENSE")}
        self.assertEqual(on_disk, set(manifest["files"]), "files added or removed by hand")
        for name, entry in manifest["files"].items():
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), entry["sha256"], name)
            self.assertNotIn("lgpl", name.lower())


class VendorScriptTests(unittest.TestCase):
    RULE = "rules:\n  - id: {id}\n    message: m\n    severity: ERROR\n    languages: [python]\n    pattern: eval(...)\n"

    def make_clone(self, license_text: str = "MIT License\n\nPermission is hereby granted, free of charge") -> Path:
        src = Path(self.tmp.name) / "sast-rules"
        (src / "python" / "eval").mkdir(parents=True)
        (src / "lgpl" / "python").mkdir(parents=True)
        (src / "ci").mkdir()
        (src / "LICENSE").write_text(license_text, encoding="utf-8")
        (src / "python" / "eval" / "rule-eval.yml").write_text(self.RULE.format(id="gl-eval"), encoding="utf-8")
        (src / "python" / "eval" / "rule-cc.yml").write_text(
            self.RULE.format(id="gl-cc") + "    metadata:\n      license: Commons Clause License Condition v1.0[LGPL-2.1-only]\n",
            encoding="utf-8")
        (src / "lgpl" / "python" / "rule.yml").write_text(self.RULE.format(id="gl-lgpl"), encoding="utf-8")
        (src / "ci" / "pipeline.yml").write_text("stages: [test]\n", encoding="utf-8")
        (src / "python" / "eval" / "notes.yml").write_text("title: not a rule\n", encoding="utf-8")
        for argv in (["init", "-q"], ["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(src), *argv], check=True)
        return src

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dest = Path(self.tmp.name) / "out" / "gitlab"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_script(self, src: Path) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return vendor_sast_rules.main(["--source", str(src), "--dest", str(self.dest)])

    def test_copies_only_mit_rule_files(self) -> None:
        self.assertEqual(self.run_script(self.make_clone()), 0)
        manifest = json.loads((self.dest / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(set(manifest["files"]), {"python/eval/rule-eval.yml"})
        self.assertEqual(set(manifest["excluded"]), {"python/eval/rule-cc.yml", "lgpl/python/rule.yml"})
        self.assertEqual(manifest["rules"], 1)
        self.assertRegex(manifest["files"]["python/eval/rule-eval.yml"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse((self.dest / "lgpl").exists())
        self.assertIn("Permission is hereby granted", (self.dest / "LICENSE").read_text(encoding="utf-8"))

    @unittest.skipIf(OPENGREP is None, "opengrep not on PATH")
    def test_drops_rules_the_engine_cannot_parse(self) -> None:
        src = self.make_clone()
        (src / "python" / "eval" / "rule-bad.yml").write_text(
            "rules:\n  - id: gl-bad\n    message: m\n    severity: ERROR\n    languages: [csharp]\n    pattern: (...) => true;\n",
            encoding="utf-8")
        subprocess.run(["git", "-C", str(src), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(src), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "bad"], check=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = vendor_sast_rules.main(["--source", str(src), "--dest", str(self.dest), "--engine", OPENGREP])
        self.assertEqual(code, 0)
        manifest = json.loads((self.dest / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(set(manifest["files"]), {"python/eval/rule-eval.yml"})
        self.assertIn("cannot parse", manifest["excluded"]["python/eval/rule-bad.yml"])
        self.assertFalse((self.dest / "python" / "eval" / "rule-bad.yml").exists())

    def test_refuses_local_changes(self) -> None:
        src = self.make_clone()
        (src / "python" / "eval" / "rule-eval.yml").write_text(self.RULE.format(id="edited"), encoding="utf-8")
        self.assertEqual(self.run_script(src), 2)
        self.assertFalse(self.dest.exists())

    def test_refuses_a_non_mit_license(self) -> None:
        self.assertEqual(self.run_script(self.make_clone("GNU LESSER GENERAL PUBLIC LICENSE")), 2)
        self.assertFalse(self.dest.exists())


class ToolLockTests(unittest.TestCase):
    def test_semgrep_and_its_mcp_stay_out_of_the_tools_lock(self) -> None:
        lock = (KIT / "requirements-tools-lock.txt").read_text(encoding="utf-8")
        self.assertNotRegex(lock, r"(?m)^semgrep==", "Semgrep pins a vulnerable mcp; G2 uses the Opengrep binary")
        self.assertNotRegex(lock, r"(?m)^mcp==1\.", "mcp 1.x is back in the tools lock")

    @staticmethod
    def pinned(line: str, value: str) -> bool:
        """Would G1 drop the candidate `value` found on `line` as a pinned hash?"""
        sys.path.insert(0, str(KIT / "producers"))
        import secrets_scope
        return hashlib.sha1(value.encode()).hexdigest() in secrets_scope.pinned_hashes(line, ".github/workflows/a.yml")

    def test_g1_ignores_a_pinned_commit_sha_in_a_workflow_and_nothing_else(self) -> None:
        sha = hashlib.sha1(b"any commit").hexdigest()  # built at run time: a literal SHA here would itself trip G1
        self.assertTrue(self.pinned(f"      kit_ref: {sha}", sha))
        self.assertTrue(self.pinned(f'      kit_ref: "{sha}"', sha))
        self.assertFalse(self.pinned(f"      api_key: {sha}", sha))
        self.assertFalse(self.pinned(f"      kit_ref: {sha} # plus something else", sha))
        # The same commit checked out with actions/checkout (`ref:`), as a client's evaluation job does.
        self.assertTrue(self.pinned(f"          ref: {sha}", sha))
        self.assertTrue(self.pinned(f"          ref: '{sha}'", sha))
        self.assertFalse(self.pinned(f"          ref: {sha} # a comment could hide a secret", sha))
        self.assertFalse(self.pinned(f"          refresh_token: {sha}", sha))
        self.assertFalse(self.pinned(f"          preref: {sha}", sha))
        # Only where workflow pins live: the same line in application code is still scanned.
        sys.path.insert(0, str(KIT / "producers"))
        import secrets_scope
        self.assertEqual(secrets_scope.pinned_hashes(f"ref: {sha}", "app/settings.yml"), set())

    def test_the_documented_workflow_snippets_pass_g1(self) -> None:
        """A user who copies the README or QUICKSTART workflow must not get a G1 finding on kit_ref."""
        for doc in ("README.md", "docs/QUICKSTART.md"):
            lines = [line for line in (KIT / doc).read_text(encoding="utf-8").splitlines()
                     if re.match(r"\s*kit_ref:\s*[0-9a-f]{40}", line)]
            self.assertTrue(lines, doc)
            for line in lines:
                self.assertTrue(self.pinned(line, line.split(":", 1)[1].strip()), f"{doc}: {line.strip()}")

    def test_g1_skips_only_the_hash_pinned_vendored_rules(self) -> None:
        policy = json.loads((KIT / "policy" / "ai-security-gates.v2.json").read_text(encoding="utf-8"))
        g1 = next(g for g in policy["gates"] if g["id"] == "G1-secrets")
        rule_paths = [p for p in g1["exclude_paths"] if "rules/" in p]
        self.assertEqual(rule_paths, ["*/rules/sast/gitlab/*"], "the kit's own rules stay under G1")

    def test_g2_runs_the_pinned_opengrep_on_the_kit_rules(self) -> None:
        tools = json.loads((KIT / "config" / "binary-tools.json").read_text(encoding="utf-8"))["tools"]
        self.assertRegex(tools["opengrep"]["assets"]["linux-x86_64"]["sha256"], r"^[0-9a-f]{64}$")
        config = json.loads((KIT / "config" / "aisec.config.json").read_text(encoding="utf-8"))
        step = next(s for s in config["steps"] if s["id"] == "sast-opengrep")
        self.assertEqual(step["argv"][0], "opengrep")
        self.assertEqual(config["vars"]["sast_rules"], "{kit}/rules/sast")
        self.assertFalse(any(s["argv"][0] == "semgrep" for s in config["steps"]))


if __name__ == "__main__":
    unittest.main()
