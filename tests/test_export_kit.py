# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Exporting the kit into its own repository: from git, complete, verified, without lab files."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))

import export_kit  # noqa: E402


def run(cwd: Path, *argv: str) -> None:
    subprocess.run(argv, cwd=cwd, check=True, capture_output=True)


class ExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.lab = Path(self.tmp.name) / "lab"
        kit = self.lab / "kit"
        files = {
            "kit/aisec.py": "print('kit')\n",
            "kit/README.md": "# kit\n",
            "kit/BITACORA.md": "lab history\n",
            "kit/progress/current.md": "lab notes\n",
            "kit/results/2026-11-16/run.json": "{}\n",
            "kit/Doc_ES": "old doc\n",
            "kit/tests/test_x.py": "pass\n",
            "kit/tools/run.sh": "#!/bin/sh\necho run\n",
            "kit/adapters/github/ai-secure-pipeline.yml": "name: reusable\n",
            "fase1-lab/model.py": "lab code\n",
        }
        files.update({f"kit/{src}": f"{src}\n" for src in export_kit.PACKAGING if not src.startswith("adapters/")})
        for name, text in files.items():
            (self.lab / name).parent.mkdir(parents=True, exist_ok=True)
            (self.lab / name).write_text(text, encoding="utf-8")
        baseline = {"version": "1.5.0", "plugins_used": [], "filters_used": [], "results": {
            "kit/tests/test_x.py": [{"type": "Secret Keyword", "filename": "kit/tests/test_x.py", "line_number": 1}],
            "fase1-lab/model.py": [{"type": "Secret Keyword", "filename": "fase1-lab/model.py", "line_number": 1}]}}
        (self.lab / ".secrets.baseline").write_text(json.dumps(baseline), encoding="utf-8")
        reviewed = {"description": "d", "artifacts": [
            {"path": "kit/guards/prompt.py", "sha256": "ab" * 32, "reviewed": True},
            {"path": "fase1-lab/model.py", "sha256": "cd" * 32, "reviewed": True}]}
        (self.lab / ".aisec").mkdir()
        (self.lab / ".aisec" / "reviewed_artifacts.json").write_text(json.dumps(reviewed), encoding="utf-8")
        (self.lab / "kit" / "tools" / "run.sh").chmod(0o755)
        run(self.lab, "git", "init", "-q")
        run(self.lab, "git", "add", "-A")
        run(self.lab, "git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "lab")
        self.kit = kit
        self.out = Path(self.tmp.name) / "standalone"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def export(self) -> dict:
        return export_kit.export(self.kit, self.out)

    def test_kit_files_and_packaging_land_where_a_repository_needs_them(self) -> None:
        manifest = self.export()
        self.assertEqual(manifest["kit_path"], "kit")
        for path in ("aisec.py", "README.md", "tests/test_x.py", "LICENSE", "NOTICE", ".gitignore",
                     ".github/workflows/ci.yml", ".github/workflows/aisec-kit.yml", ".aisec/profiles.json",
                     ".secrets.baseline", "EXPORT.json"):
            self.assertTrue((self.out / path).is_file(), path)
        # The reusable workflow exists once in the kit, where callers point their `uses:` line.
        self.assertFalse((self.out / "adapters/github/ai-secure-pipeline.yml").exists())
        self.assertEqual((self.out / ".github/workflows/aisec-kit.yml").read_text(), "name: reusable\n")
        self.assertEqual(export_kit.verify(self.out, self.kit), [])

    def test_lab_history_and_other_phases_are_left_out(self) -> None:
        manifest = self.export()
        self.assertFalse((self.out / "DOCUMENTACION.md").exists())
        self.assertFalse((self.out / "BITACORA.md").exists())
        self.assertFalse((self.out / "progress").exists())
        self.assertFalse((self.out / "results").exists())
        self.assertFalse((self.out / "Doc_ES").exists())
        self.assertFalse((self.out / "packaging").exists())
        self.assertFalse(any(p.name == "model.py" for p in self.out.rglob("*")))
        self.assertIn("BITACORA.md", manifest["excluded"])

    def test_baseline_keeps_only_kit_entries_without_the_prefix(self) -> None:
        self.export()
        baseline = json.loads((self.out / ".secrets.baseline").read_text())
        self.assertEqual(list(baseline["results"]), ["tests/test_x.py"])
        self.assertEqual(baseline["results"]["tests/test_x.py"][0]["filename"], "tests/test_x.py")
        self.assertEqual(baseline["version"], "1.5.0")

    def test_reviewed_artifacts_keep_only_kit_entries_with_their_hashes(self) -> None:
        self.export()
        reviewed = json.loads((self.out / ".aisec" / "reviewed_artifacts.json").read_text())
        self.assertEqual(reviewed["artifacts"], [{"path": "guards/prompt.py", "sha256": "ab" * 32, "reviewed": True}])

    def test_exports_what_git_has_not_the_working_tree(self) -> None:
        (self.kit / "aisec.py").write_text("tampered locally\n", encoding="utf-8")
        with self.assertRaises(export_kit.ExportError):
            self.export()
        run(self.lab, "git", "checkout", "-q", "--", "kit/aisec.py")
        (self.kit / "untracked.py").write_text("x\n", encoding="utf-8")
        with self.assertRaises(export_kit.ExportError):
            self.export()

    def test_refuses_a_destination_that_is_not_empty(self) -> None:
        self.out.mkdir()
        (self.out / "something").write_text("x", encoding="utf-8")
        with self.assertRaises(export_kit.ExportError):
            self.export()

    def test_verify_catches_changed_added_and_missing_files(self) -> None:
        self.export()
        (self.out / "aisec.py").write_text("changed\n", encoding="utf-8")
        (self.out / "extra.py").write_text("added\n", encoding="utf-8")
        (self.out / "NOTICE").unlink()
        problems = "\n".join(export_kit.verify(self.out, self.kit))
        self.assertIn("changed since export: aisec.py", problems)
        self.assertIn("not in EXPORT.json: extra.py", problems)
        self.assertIn("missing: NOTICE", problems)

    def test_verify_compares_against_git_even_if_the_manifest_was_edited(self) -> None:
        self.export()
        (self.out / "aisec.py").write_text("forged\n", encoding="utf-8")
        manifest = json.loads((self.out / "EXPORT.json").read_text())
        manifest["files"]["aisec.py"]["sha256"] = export_kit.sha256(b"forged\n")
        (self.out / "EXPORT.json").write_text(json.dumps(manifest), encoding="utf-8")
        self.assertIn("differs from kit/aisec.py", "\n".join(export_kit.verify(self.out, self.kit)))

    def test_executable_files_stay_executable(self) -> None:
        export_kit.export(self.lab / "kit", self.out)
        self.assertTrue(os.access(self.out / "tools" / "run.sh", os.X_OK))
        self.assertFalse(os.access(self.out / "aisec.py", os.X_OK))

    def test_the_kit_describes_its_reviewed_artifacts_in_its_own_words(self) -> None:
        lab = {"description": "Instrucciones de agentes (texto del laboratorio)", "artifacts": []}
        self.assertEqual(export_kit.reviewed_for_kit(lab, "kit")["description"], export_kit.REVIEWED_DESCRIPTION)
        example = json.loads((export_kit.KIT / "examples/dot-aisec/reviewed_artifacts.json").read_text())
        self.assertEqual(export_kit.REVIEWED_DESCRIPTION, example["description"])

    def test_cli_exports_verifies_and_fails_closed(self) -> None:
        real_kit, export_kit.KIT = export_kit.KIT, self.kit
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(export_kit.main(["--out", str(self.out)]), 0)
                self.assertEqual(export_kit.main(["--verify", str(self.out)]), 0)
                (self.out / "aisec.py").write_text("changed\n", encoding="utf-8")
                self.assertEqual(export_kit.main(["--verify", str(self.out)]), 2)
                self.assertEqual(export_kit.main(["--out", str(self.out)]), 2)  # not empty any more
            self.assertIn("verified", out.getvalue())
        finally:
            export_kit.KIT = real_kit


class RealKitTests(unittest.TestCase):
    def test_every_packaging_file_is_in_place(self) -> None:
        exported = not (KIT / "packaging").is_dir()
        for src, dest in export_kit.PACKAGING.items():
            path = KIT / (dest if exported else src)
            self.assertTrue(path.is_file(), path)


if __name__ == "__main__":
    unittest.main()
