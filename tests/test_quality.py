# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""tools/quality.py: what it counts as the kit's own code, docstrings, complexity, targets and report."""
from __future__ import annotations

import ast
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "tools"))
import quality  # noqa: E402


def function(source: str) -> ast.FunctionDef:
    return ast.parse(textwrap.dedent(source)).body[0]


class ComplexityTests(unittest.TestCase):
    def test_straight_code_scores_one(self) -> None:
        self.assertEqual(quality.complexity(function("def f(x):\n    return x + 1\n")), 1)

    def test_each_decision_adds_one(self) -> None:
        source = """
        def f(items, flag):
            if flag and items:          # if: 1, and: 1
                return 1
            elif not items:             # elif: 1
                return 2
            for item in items:          # for: 1
                try:
                    pass
                except ValueError:      # except: 1
                    pass
            return [i for i in items if i]   # loop: 1, filter: 1
        """
        self.assertEqual(quality.complexity(function(source)), 8)

    def test_a_nested_function_is_measured_on_its_own(self) -> None:
        source = """
        def outer(x):
            def inner(y):
                if y:
                    return y
            return inner(x)
        """
        self.assertEqual(quality.complexity(function(source)), 1)


class StructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")

    def test_tests_generated_code_and_vendored_rules_are_not_own_code(self) -> None:
        for rel in ("core/engine.py", "tests/test_x.py", "pkg/tests/test_y.py", "rules/sast/r.py", "svc/api_pb2.py"):
            self.write(rel, '"""doc"""\n')
        own = [p.relative_to(self.root).as_posix() for p in quality.own_python_files(self.root)]
        self.assertEqual(own, ["core/engine.py"])

    def test_missing_docstrings_are_named_and_private_names_are_exempt(self) -> None:
        self.write("m.py", '''
            """Module."""
            def documented():
                """Does a thing."""
            def undocumented():
                pass
            def _helper():
                pass
            class Thing:
                def method(self):
                    pass
            ''')
        result = quality.measure_structure(self.root)
        self.assertEqual(result["missing_docstrings"], ["m.py:5 undocumented", "m.py:9 Thing", "m.py:10 method"])
        self.assertEqual(result["docstring_percent"], 40.0)  # module + documented, of five public items

    def test_functions_above_the_limit_are_listed_worst_first(self) -> None:
        branches = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(quality.COMPLEXITY_MAX + 3))
        self.write("m.py", '"""Module."""\ndef busy(x):\n    """Many branches."""\n' + branches)
        result = quality.measure_structure(self.root)
        self.assertEqual(result["functions_over_complexity"], 1)
        self.assertEqual(result["too_complex"][0], {"function": "m.py:2 busy", "complexity": quality.COMPLEXITY_MAX + 4})


class TargetTests(unittest.TestCase):
    def met(self) -> dict:
        return {"coverage_percent": 90.0, "docstring_percent": 100.0, "functions_over_complexity": 0, "lint_issues": 0}

    def test_meeting_every_target_misses_nothing(self) -> None:
        self.assertEqual(quality.missed_targets(self.met()), [])

    def test_minimums_and_maximums_are_judged_in_their_direction(self) -> None:
        result = self.met() | {"coverage_percent": 70.0, "lint_issues": 3}
        missed = quality.missed_targets(result)
        self.assertEqual(len(missed), 2)
        self.assertIn("coverage_percent: 70.0 (at least", missed[0])
        self.assertIn("lint_issues: 3 (at most", missed[1])

    def test_a_measure_that_did_not_run_is_not_judged(self) -> None:
        self.assertEqual(quality.missed_targets(self.met() | {"coverage_percent": None, "lint_issues": None}), [])

    def test_the_report_says_what_did_not_run(self) -> None:
        text = quality.markdown(self.met() | {"coverage_percent": None, "too_complex": [], "coverage_files": {}})
        self.assertIn("| Test coverage (%) | not run |", text)


class LockTests(unittest.TestCase):
    def test_the_development_tools_are_pinned_by_hash_and_kept_out_of_the_client_lock(self) -> None:
        lock = (KIT / "requirements-dev-lock.txt").read_text(encoding="utf-8")
        for package in ("coverage==", "ruff=="):
            self.assertIn(package, lock)
        self.assertIn("--hash=sha256:", lock)
        tools = (KIT / "requirements-tools-lock.txt").read_text(encoding="utf-8")
        self.assertNotRegex(tools, r"(?m)^(coverage|ruff)==", "clients do not need the development tools")


if __name__ == "__main__":
    unittest.main()
