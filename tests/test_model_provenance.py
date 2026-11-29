# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""G6 model admission (core/model_provenance.py): hashing, AIBOM, each check, the decision and the CLI.

Every model here is a folder of small synthetic files; nothing is downloaded or loaded.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "core"))
import model_provenance as mp  # noqa: E402

REVISION = hashlib.sha1(b"model revision").hexdigest()  # built at run time: a literal SHA would trip G1
METADATA = {"model_id": "acme/guard-small", "revision": REVISION, "publisher": "acme", "license": "apache-2.0",
            "datasets": ["synthetic-prompts"], "use_cases": ["prompt-injection screening"], "task": "classification"}
SIGNER = {"identity": "https://github.com/acme/models/.github/workflows/sign.yml@refs/heads/main",
          "issuer": "https://token.actions.githubusercontent.com"}
POLICY = {"approved_publishers": ["acme"], "approved_models": [{"model_id": "acme/guard-small", "revision": REVISION}],
          "signer": SIGNER, "min_completeness": 100}
CLEAN_SCAN = {"issues": [], "errors": [], "summary": {"total_issues": 0}}


class ModelFolder:
    """A temporary model directory with a safetensors file and its config."""

    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.dir = self.root / "model"
        self.dir.mkdir()
        (self.dir / "model.safetensors").write_bytes(b"weights")
        (self.dir / "config.json").write_text('{"labels": 2}', encoding="utf-8")

    def signature(self, **overrides: object) -> dict:
        record = {"exit_status": 0, **SIGNER, "manifest_sha256": mp.manifest_digest(mp.hash_model_dir(self.dir))}
        return record | overrides

    def close(self) -> None:
        self.tmp.cleanup()


class HashingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = ModelFolder()

    def tearDown(self) -> None:
        self.model.close()

    def test_every_file_is_hashed_by_relative_path(self) -> None:
        (self.model.dir / "sub").mkdir()
        (self.model.dir / "sub" / "vocab.txt").write_text("a", encoding="utf-8")
        hashes = mp.hash_model_dir(self.model.dir)
        self.assertEqual(sorted(hashes), ["config.json", "model.safetensors", "sub/vocab.txt"])
        self.assertEqual(hashes["sub/vocab.txt"], hashlib.sha256(b"a").hexdigest())

    def test_a_symlink_an_empty_folder_or_no_folder_is_refused(self) -> None:
        (self.model.dir / "link.json").symlink_to(self.model.dir / "config.json")
        with self.assertRaisesRegex(mp.ProvenanceError, "symlink not allowed"):
            mp.hash_model_dir(self.model.dir)
        empty = self.model.root / "empty"
        empty.mkdir()
        with self.assertRaisesRegex(mp.ProvenanceError, "empty"):
            mp.hash_model_dir(empty)
        with self.assertRaisesRegex(mp.ProvenanceError, "does not exist"):
            mp.hash_model_dir(self.model.root / "absent")

    def test_the_manifest_digest_ignores_order_but_not_content(self) -> None:
        hashes = mp.hash_model_dir(self.model.dir)
        self.assertEqual(mp.manifest_digest(hashes), mp.manifest_digest(dict(reversed(list(hashes.items())))))
        self.assertNotEqual(mp.manifest_digest(hashes), mp.manifest_digest(hashes | {"config.json": "0" * 64}))


class AibomTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = ModelFolder()
        self.bom = mp.build_aibom(self.model.dir, METADATA, "2026-11-29T00:00:00Z")

    def tearDown(self) -> None:
        self.model.close()

    def test_a_complete_aibom_scores_100_and_is_reproducible(self) -> None:
        self.assertEqual(mp.completeness(self.bom), {"score": 100, "missing": []})
        self.assertEqual(self.bom, mp.build_aibom(self.model.dir, METADATA, "2026-11-29T00:00:00Z"))
        self.assertEqual(self.bom["metadata"]["tools"]["components"][0]["name"], "aisec-kit-model-provenance")

    def test_missing_documentation_lowers_the_score_and_says_what_is_missing(self) -> None:
        sparse = {k: METADATA[k] for k in ("model_id", "publisher")} | {"revision": "main"}
        result = mp.completeness(mp.build_aibom(self.model.dir, sparse, "t"))
        self.assertEqual(result["missing"], ["revision", "license", "datasets", "use_cases"])
        self.assertEqual(result["score"], 43)

    def test_identity_metadata_is_required(self) -> None:
        with self.assertRaisesRegex(mp.ProvenanceError, "metadata.publisher is required"):
            mp.build_aibom(self.model.dir, {"model_id": "acme/x", "revision": REVISION}, "t")

    def test_a_bom_must_hold_one_model_with_one_hash_per_file(self) -> None:
        with self.assertRaisesRegex(mp.ProvenanceError, "not a CycloneDX BOM"):
            mp.aibom_file_hashes({"bomFormat": "SPDX"})
        two_models = self.bom | {"components": self.bom["components"] * 2}
        with self.assertRaisesRegex(mp.ProvenanceError, "exactly one machine-learning-model"):
            mp.aibom_file_hashes(two_models)
        self.bom["components"][0]["components"][0]["hashes"] = []
        with self.assertRaisesRegex(mp.ProvenanceError, "exactly one SHA-256"):
            mp.aibom_file_hashes(self.bom)

    def test_the_folder_is_compared_file_by_file_with_the_approved_bom(self) -> None:
        (self.model.dir / "config.json").write_text('{"labels": 3}', encoding="utf-8")
        (self.model.dir / "extra.txt").write_text("x", encoding="utf-8")
        (self.model.dir / "model.safetensors").unlink()
        self.assertEqual(mp.verify_against_aibom(self.model.dir, self.bom),
                         {"missing": ["model.safetensors"], "unexpected": ["extra.txt"], "changed": ["config.json"]})


class CheckTests(unittest.TestCase):
    def test_origin_needs_an_approved_publisher_an_allow_listed_model_and_a_pinned_commit(self) -> None:
        self.assertEqual(mp.check_origin("acme/guard-small", REVISION, POLICY), [])
        self.assertEqual(mp.check_origin("not a model id", REVISION, POLICY), ["invalid_model_id"])
        self.assertIn("revision_not_pinned", mp.check_origin("acme/guard-small", "main", POLICY))
        self.assertIn("revision_not_approved", mp.check_origin("acme/guard-small", "f" * 40, POLICY))
        self.assertEqual(mp.check_origin("other/model", REVISION, POLICY), ["unapproved_publisher", "model_not_allow_listed"])

    def test_a_publisher_that_imitates_an_approved_one_is_named_as_such(self) -> None:
        for lookalike in ("acm3", "acme-", "acmee", "ACME_"):
            with self.subTest(lookalike):
                self.assertIn("lookalike_publisher", mp.check_origin(f"{lookalike}/guard-small", REVISION, POLICY))

    def test_only_formats_that_cannot_run_code_are_admitted(self) -> None:
        model = ModelFolder()
        try:
            for name in ("LICENSE", "tokenizer.json", "weights.pkl", "custom.xyz"):
                (model.dir / name).write_text("x", encoding="utf-8")
            self.assertEqual(sorted(mp.check_format(model.dir)), ["code_capable_format:weights.pkl", "unknown_format:custom.xyz"])
        finally:
            model.close()

    def test_modelscan_evidence_must_exist_be_well_formed_and_show_no_issue_or_error(self) -> None:
        self.assertEqual(mp.check_modelscan(CLEAN_SCAN), [])
        self.assertEqual(mp.check_modelscan(None), ["modelscan_evidence_missing"])
        self.assertEqual(mp.check_modelscan({"issues": "x"}), ["modelscan_evidence_malformed"])
        found = mp.check_modelscan(CLEAN_SCAN | {"issues": [{"severity": "CRITICAL"}], "errors": ["unreadable"]})
        self.assertEqual(found, ["modelscan_issue:CRITICAL", "modelscan_scan_error"])

    def test_the_signature_must_verify_from_the_pinned_signer_over_these_files(self) -> None:
        model = ModelFolder()
        try:
            digest = mp.manifest_digest(mp.hash_model_dir(model.dir))
            self.assertEqual(mp.check_signature(model.signature(), POLICY, digest), [])
            self.assertEqual(mp.check_signature(None, POLICY, digest), ["signature_evidence_missing"])
            wrong = model.signature(exit_status=1, identity="someone-else", issuer="other", manifest_sha256="0" * 64)
            self.assertEqual(mp.check_signature(wrong, POLICY, digest),
                             ["signature_invalid", "signer_identity_mismatch", "signer_issuer_mismatch",
                              "signature_not_bound_to_these_files"])
            # A policy that pins no signer admits no signature.
            self.assertIn("signer_identity_mismatch", mp.check_signature(model.signature(), {}, digest))
        finally:
            model.close()


class DecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = ModelFolder()
        self.bom = mp.build_aibom(self.model.dir, METADATA, "t")

    def tearDown(self) -> None:
        self.model.close()

    def decide(self, **changes: object) -> mp.Decision:
        args = {"aibom": self.bom, "policy": POLICY, "modelscan_evidence": CLEAN_SCAN,
                "signature_evidence": self.model.signature()} | changes
        return mp.evaluate_admission(self.model.dir, **args)

    def test_a_model_passing_every_check_is_allowed(self) -> None:
        decision = self.decide()
        self.assertEqual((decision.decision, decision.deny_reasons, decision.review_reasons), ("allow", [], []))
        self.assertEqual(decision.as_dict()["tool"], "aisec-kit-model-provenance")

    def test_any_failed_check_denies_and_every_reason_is_listed(self) -> None:
        signed_before = self.model.signature()
        (self.model.dir / "config.json").write_text("{}", encoding="utf-8")
        decision = self.decide(modelscan_evidence=None, signature_evidence=signed_before)
        self.assertEqual(decision.decision, "deny")
        for reason in ("aibom_changed:config.json", "modelscan_evidence_missing", "signature_not_bound_to_these_files"):
            self.assertIn(reason, decision.deny_reasons)

    def test_incomplete_documentation_alone_asks_for_review(self) -> None:
        decision = self.decide(policy=POLICY | {"min_completeness": 100},
                               aibom=mp.build_aibom(self.model.dir, METADATA | {"license": ""}, "t"))
        self.assertEqual((decision.decision, decision.review_reasons), ("require_review", ["aibom_incomplete:license"]))

    def test_evidence_that_cannot_be_read_denies(self) -> None:
        self.assertEqual(self.decide(aibom={"bomFormat": "x"}).deny_reasons, ["unevaluable:not a CycloneDX BOM"])


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = ModelFolder()
        self.work = self.model.root

    def tearDown(self) -> None:
        self.model.close()

    def write(self, name: str, data: object) -> Path:
        path = self.work / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_main(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mp.main(list(args))
        return code, out.getvalue()

    def test_build_record_and_admit_a_model_end_to_end(self) -> None:
        bom, sig = self.work / "aibom.json", self.work / "signature.json"
        code, _ = self.run_main("aibom", "--model-dir", str(self.model.dir), "--metadata",
                                str(self.write("meta.json", METADATA)), "--timestamp", "t", "--out", str(bom))
        self.assertEqual(code, 0)
        (self.work / "model.sig").write_bytes(b"signature")
        code, _ = self.run_main("record-signature", "--model-dir", str(self.model.dir), "--exit-status", "0",
                                "--identity", SIGNER["identity"], "--issuer", SIGNER["issuer"],
                                "--signature-file", str(self.work / "model.sig"), "--out", str(sig))
        self.assertEqual(code, 0)
        code, text = self.run_main("admit", "--model-dir", str(self.model.dir), "--aibom", str(bom),
                                   "--policy", str(self.write("policy.json", POLICY)),
                                   "--modelscan", str(self.write("scan.json", CLEAN_SCAN)), "--signature", str(sig),
                                   "--out", str(self.work / "decision.json"))
        self.assertEqual((code, json.loads(text)["decision"]), (0, "allow"))
        self.assertTrue((self.work / "decision.json").is_file())

    def test_the_digest_command_prints_the_manifest_digest(self) -> None:
        code, text = self.run_main("digest", "--model-dir", str(self.model.dir))
        self.assertEqual((code, text.strip()), (0, mp.manifest_digest(mp.hash_model_dir(self.model.dir))))

    def test_a_denied_or_unreadable_admission_exits_1(self) -> None:
        bom = self.write("aibom.json", mp.build_aibom(self.model.dir, METADATA, "t"))
        code, text = self.run_main("admit", "--model-dir", str(self.model.dir), "--aibom", str(bom),
                                   "--policy", str(self.write("policy.json", POLICY)))
        self.assertEqual((code, json.loads(text)["decision"]), (1, "deny"))
        (self.work / "broken.json").write_text("{not json", encoding="utf-8")
        code, text = self.run_main("admit", "--model-dir", str(self.model.dir), "--aibom", str(self.work / "broken.json"),
                                   "--policy", str(self.write("policy2.json", POLICY)))
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(text)["deny_reasons"][0].startswith("unevaluable:"))
        self.write("list.json", [])
        code, _ = self.run_main("admit", "--model-dir", str(self.model.dir), "--aibom", str(self.work / "list.json"),
                                "--policy", str(self.write("policy3.json", POLICY)))
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
