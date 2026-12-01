#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Measure how readable and how well tested the kit's own code is.

    python3.12 tools/quality.py                       # report, never fails
    python3.12 tools/quality.py --enforce             # fail when a target below is missed
    python3.12 tools/quality.py --summary "$GITHUB_STEP_SUMMARY" --out reports/quality.json

Four measures, all on the kit's own Python (tests, generated protobuf code and vendored
rules are left out, see OWN_CODE_EXCLUDED):

  - test coverage: the unit tests run under coverage.py (lines executed / lines);
  - docstrings: every module and every public function, method and class should say what it
    does (public = name not starting with "_");
  - complexity: McCabe cyclomatic complexity per function, computed here from the syntax tree
    (1 + one per decision: if, loop, except, boolean operator, comprehension filter, ...);
  - lint: `ruff check --isolated`: its default rules, whatever configuration the machine has.

Coverage and lint need coverage.py and ruff (requirements-dev-lock.txt); without them those two
measures are reported as not run. The report is evidence for a person, not a gate: the
security gates live in aisec.py. --enforce exists so that a target, once met, is kept.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]

# Code that is not the kit's own, or not code a reader maintains.
OWN_CODE_EXCLUDED = ("tests/*", "*/tests/*", "rules/*", "*_pb2.py", "*_pb2_grpc.py")

# Targets for --enforce. A function above COMPLEXITY_MAX should be split; the rest are minimums.
COMPLEXITY_MAX = 15
TARGETS = {"coverage_percent": 85.0, "docstring_percent": 100.0, "functions_over_complexity": 0, "lint_issues": 0}


def own_python_files(root: Path = KIT) -> list[Path]:
    """The kit's own .py files, sorted, without OWN_CODE_EXCLUDED."""
    files = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if "__pycache__" in path.parts or rel.startswith((".git/", "reports/")):
            continue
        if not any(fnmatch.fnmatch(rel, pattern) for pattern in OWN_CODE_EXCLUDED):
            files.append(path)
    return files


def complexity(node: ast.AST) -> int:
    """McCabe cyclomatic complexity of a function: 1 plus one per decision point in its body.

    Nested functions and classes are measured on their own, so they are not counted here.
    """
    score = 1
    stack = list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(child, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
                              ast.Assert, ast.match_case)):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1   # `a and b and c` is two decisions
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)      # the loop, and each filter
        stack.extend(ast.iter_child_nodes(child))
    return score


def inspect_file(path: Path, root: Path = KIT) -> dict:
    """Docstring and complexity facts for one file."""
    rel = path.relative_to(root).as_posix()
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    public, missing, complex_ = 1, [], []
    if not ast.get_docstring(tree):
        missing.append(f"{rel} (module)")
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not node.name.startswith("_"):
            public += 1
            if not ast.get_docstring(node):
                missing.append(f"{rel}:{node.lineno} {node.name}")
        if not isinstance(node, ast.ClassDef):
            score = complexity(node)
            if score > COMPLEXITY_MAX:
                complex_.append({"function": f"{rel}:{node.lineno} {node.name}", "complexity": score})
    return {"public": public, "missing_docstrings": missing, "too_complex": complex_}


def measure_structure(root: Path = KIT) -> dict:
    """Docstrings and complexity over all of the kit's own files."""
    public, missing, complex_ = 0, [], []
    for path in own_python_files(root):
        facts = inspect_file(path, root)
        public += facts["public"]
        missing += facts["missing_docstrings"]
        complex_ += facts["too_complex"]
    documented = public - len(missing)
    return {
        "files": len(own_python_files(root)),
        "docstring_percent": round(100.0 * documented / public, 1) if public else 100.0,
        "missing_docstrings": missing,
        "functions_over_complexity": len(complex_),
        "too_complex": sorted(complex_, key=lambda item: -item["complexity"]),
    }


def measure_coverage(root: Path = KIT) -> dict | None:
    """Line coverage of the kit's own files by its unit tests; None when coverage.py is missing."""
    if subprocess.run([sys.executable, "-c", "import coverage"], capture_output=True, check=False).returncode:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        data, report = Path(tmp) / ".coverage", Path(tmp) / "coverage.json"
        omit = ",".join(str(root / pattern) for pattern in OWN_CODE_EXCLUDED + ("services/*",))
        run = subprocess.run([sys.executable, "-m", "coverage", "run", f"--data-file={data}", f"--source={root}",
                              f"--omit={omit}", "-m", "unittest", "discover", "-b", "-s", str(root / "tests")],
                             cwd=root, capture_output=True, text=True, check=False)
        if run.returncode:
            return {"error": "the unit tests failed under coverage", "detail": run.stderr.strip().splitlines()[-5:]}
        subprocess.run([sys.executable, "-m", "coverage", "json", f"--data-file={data}", "-o", str(report), "-q"],
                       cwd=root, check=True, capture_output=True)
        totals = json.loads(report.read_text(encoding="utf-8"))
    files = {Path(name).resolve().relative_to(root).as_posix(): round(info["summary"]["percent_covered"], 1)
             for name, info in totals["files"].items()}
    return {"coverage_percent": round(totals["totals"]["percent_covered"], 1),
            "files": dict(sorted(files.items(), key=lambda item: item[1]))}


def measure_lint(root: Path = KIT) -> dict | None:
    """`ruff check` findings on the kit's own files; None when ruff is not installed."""
    # The environment's ruff first: it is the version the dev lock pins. Another ruff on PATH
    # may have other default rules, and the count would change from machine to machine.
    beside = Path(sys.executable).parent / "ruff"
    ruff = str(beside) if beside.is_file() else shutil.which("ruff")
    if not ruff:
        return None
    files = [str(path) for path in own_python_files(root)]
    done = subprocess.run([ruff, "check", "--isolated", "--no-cache", "--output-format", "json", *files],
                          cwd=root, capture_output=True, text=True, check=False)
    issues = json.loads(done.stdout or "[]")
    by_rule: dict[str, int] = {}
    for issue in issues:
        by_rule[issue["code"]] = by_rule.get(issue["code"], 0) + 1
    return {"lint_issues": len(issues), "by_rule": dict(sorted(by_rule.items(), key=lambda item: -item[1]))}


def missed_targets(result: dict) -> list[str]:
    """The TARGETS this result misses, in words; measures that did not run are not judged."""
    missed = []
    for key, target in TARGETS.items():
        value = result.get(key)
        if value is None:
            continue
        maximum = key in ("functions_over_complexity", "lint_issues")
        if (value > target) if maximum else (value < target):
            missed.append(f"{key}: {value} ({'at most' if maximum else 'at least'} {target})")
    return missed


def markdown(result: dict) -> str:
    """A short report for a person: the four numbers against their targets, then the worst cases."""
    def shown(key: str) -> str:
        """The value as text, or "not run" when that measure was skipped."""
        return "not run" if result.get(key) is None else str(result[key])
    lines = ["## Code quality (kit's own code)", "",
             "| Measure | Value | Target |", "| --- | --- | --- |",
             f"| Test coverage (%) | {shown('coverage_percent')} | at least {TARGETS['coverage_percent']} |",
             f"| Public code with a docstring (%) | {shown('docstring_percent')} | at least {TARGETS['docstring_percent']} |",
             f"| Functions above complexity {COMPLEXITY_MAX} | {shown('functions_over_complexity')} | at most 0 |",
             f"| Lint issues (ruff) | {shown('lint_issues')} | at most 0 |", ""]
    if result.get("too_complex"):
        lines += ["Most complex functions:", ""]
        lines += [f"- `{item['function']}`: {item['complexity']}" for item in result["too_complex"][:10]]
        lines.append("")
    low = [(name, pct) for name, pct in (result.get("coverage_files") or {}).items() if pct < 60]
    if low:
        lines += ["Files under 60% coverage:", ""] + [f"- `{name}`: {pct}%" for name, pct in low] + [""]
    if result.get("coverage_error"):
        lines += [f"Coverage not measured: {result['coverage_error']}", ""]
    return "\n".join(lines)


def measure(root: Path = KIT) -> dict:
    """All four measures in one flat result."""
    result = measure_structure(root)
    coverage = measure_coverage(root)
    if coverage and "error" in coverage:
        result["coverage_percent"], result["coverage_error"] = None, coverage["error"]
    elif coverage:
        result["coverage_percent"], result["coverage_files"] = coverage["coverage_percent"], coverage["files"]
    else:
        result["coverage_percent"] = None
    lint = measure_lint(root)
    result["lint_issues"] = lint["lint_issues"] if lint else None
    result["lint_by_rule"] = lint["by_rule"] if lint else {}
    return result


def main(argv: list[str] | None = None) -> int:
    """Command line: measure, print the report (and --summary/--out), and with --enforce exit 1
    when a target is missed."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--enforce", action="store_true", help="exit 1 when a target is missed")
    ap.add_argument("--summary", type=Path, help="append the Markdown report to this file (e.g. $GITHUB_STEP_SUMMARY)")
    ap.add_argument("--out", type=Path, help="write the full result as JSON")
    args = ap.parse_args(argv)
    result = measure()
    report = markdown(result)
    print(report)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(report + "\n")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    missed = missed_targets(result)
    for line in missed:
        print(f"quality: target missed: {line}", file=sys.stderr)
    if result.get("coverage_error"):
        return 1  # failing tests are never only advisory
    return 1 if (args.enforce and missed) else 0


if __name__ == "__main__":
    sys.exit(main())
