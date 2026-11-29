# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Model provenance for G6: AIBOM, integrity and a deny-by-default admission decision (standard library only).

The module never loads a model, never downloads anything and never runs a
signer or scanner. It hashes local files, builds a CycloneDX 1.6 ML-BOM, compares
a model directory with an approved AIBOM and combines already-recorded evidence
(origin policy, ModelScan JSON, model-signing verification record) into one
deny-by-default admission decision.

Requirement IDs (PV1-PV10) are the checks this module performs, each named where it is enforced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "aisec-kit-model-provenance"
TOOL_VERSION = "1.0.0"
MAX_FILES = 10_000
CHUNK = 1024 * 1024
COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
# Formats that can execute code on load (PV6). Safetensors and plain metadata only.
CODE_CAPABLE_SUFFIXES = frozenset(
    {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".h5", ".hdf5", ".keras", ".joblib", ".npy", ".npz"}
)
ALLOWED_SUFFIXES = frozenset(
    # .chk: plain-text checksum list some publishers ship (Meta's checklist.chk).
    {".safetensors", ".json", ".txt", ".md", ".model", ".tiktoken", ".jinja", ".yaml", ".yml", ".chk"}
)
# Plain-text files published without a known extension: documentation, and the
# .gitattributes that Hugging Face repositories carry for Git LFS. Exact names only:
# any other unknown file is still an unknown format.
ALLOWED_NAMES = frozenset({"LICENSE", "NOTICE", "COPYING", ".gitattributes"})
REQUIRED_AIBOM_FIELDS = ("supplier", "revision", "license", "datasets", "use_cases", "file_hashes", "distribution")


class ProvenanceError(ValueError):
    """Input that cannot be evaluated safely; callers must treat it as deny."""


# --------------------------------------------------------------------------- #
# Hashing (PV1, PV4)
# --------------------------------------------------------------------------- #

def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def hash_model_dir(model_dir: Path) -> dict[str, str]:
    """Return {relative_posix_path: sha256} for every regular file.

    Symlinks are refused: a link can point outside the directory or be swapped
    after approval, so it cannot be part of an approved model (PV4).
    """
    root = model_dir.resolve()
    if not root.is_dir():
        raise ProvenanceError("model directory does not exist")
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ProvenanceError(f"symlink not allowed: {path.relative_to(root).as_posix()}")
        if path.is_dir():
            continue
        if len(hashes) >= MAX_FILES:
            raise ProvenanceError("too many files in model directory")
        hashes[path.relative_to(root).as_posix()] = _sha256_file(path)
    if not hashes:
        raise ProvenanceError("model directory is empty")
    return hashes


def manifest_digest(file_hashes: dict[str, str]) -> str:
    """Order-independent digest of the whole file set."""
    lines = "".join(f"{name}\0{digest}\n" for name, digest in sorted(file_hashes.items()))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# AIBOM (PV2, PV3)
# --------------------------------------------------------------------------- #

def build_aibom(model_dir: Path, metadata: dict[str, Any], timestamp: str) -> dict[str, Any]:
    """Build a CycloneDX 1.6 ML-BOM. `timestamp` is passed in so output is reproducible."""
    for key in ("model_id", "revision", "publisher"):
        if not isinstance(metadata.get(key), str) or not metadata[key]:
            raise ProvenanceError(f"metadata.{key} is required")
    file_hashes = hash_model_dir(model_dir)
    digest = manifest_digest(file_hashes)
    model_ref = f"model:{metadata['model_id']}@{metadata['revision']}"

    datasets = [d for d in metadata.get("datasets", []) if isinstance(d, str) and d]
    dataset_components = [
        {"type": "data", "bom-ref": f"dataset:{name}", "name": name, "data": [{"type": "dataset", "name": name}]}
        for name in datasets
    ]
    model_component: dict[str, Any] = {
        "type": "machine-learning-model",
        "bom-ref": model_ref,
        "name": metadata["model_id"],
        "version": metadata["revision"],
        "publisher": metadata["publisher"],
        "supplier": {"name": metadata["publisher"]},
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "externalReferences": [{
            "type": "distribution",
            "url": f"https://huggingface.co/{metadata['model_id']}/tree/{metadata['revision']}",
        }],
        "modelCard": {
            "modelParameters": {
                "task": metadata.get("task", ""),
                "datasets": [{"ref": f"dataset:{name}"} for name in datasets],
            },
            "considerations": {"useCases": [u for u in metadata.get("use_cases", []) if isinstance(u, str) and u]},
        },
        "components": [
            {"type": "file", "bom-ref": f"file:{name}", "name": name,
             "hashes": [{"alg": "SHA-256", "content": file_hash}]}
            for name, file_hash in sorted(file_hashes.items())
        ],
    }
    if isinstance(metadata.get("license"), str) and metadata["license"]:
        model_component["licenses"] = [{"license": {"id": metadata["license"]}}]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        # Deterministic serial: same model and metadata produce the same BOM identity.
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, model_ref + digest)}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "machine-learning-model", "bom-ref": model_ref, "name": metadata["model_id"]},
        },
        "components": [model_component, *dataset_components],
    }


def _model_component(aibom: dict[str, Any]) -> dict[str, Any]:
    if aibom.get("bomFormat") != "CycloneDX" or not isinstance(aibom.get("components"), list):
        raise ProvenanceError("not a CycloneDX BOM")
    models = [c for c in aibom["components"] if isinstance(c, dict) and c.get("type") == "machine-learning-model"]
    if len(models) != 1:
        raise ProvenanceError("AIBOM must contain exactly one machine-learning-model component")
    return models[0]


def aibom_file_hashes(aibom: dict[str, Any]) -> dict[str, str]:
    """{file name: SHA-256} of the model component's files, as approved in the AIBOM (PV4).

    A file listed without exactly one SHA-256 makes the AIBOM unusable.
    """
    result: dict[str, str] = {}
    for item in _model_component(aibom).get("components", []):
        if not isinstance(item, dict) or item.get("type") != "file":
            continue
        hashes = [h.get("content") for h in item.get("hashes", []) if isinstance(h, dict) and h.get("alg") == "SHA-256"]
        if len(hashes) != 1 or not isinstance(item.get("name"), str):
            raise ProvenanceError("file component without exactly one SHA-256")
        result[item["name"]] = hashes[0]
    return result


def completeness(aibom: dict[str, Any]) -> dict[str, Any]:
    """Score documentation completeness (PV3). Missing fields are a risk signal, not an integrity failure."""
    model = _model_component(aibom)
    card = model.get("modelCard") or {}
    present = {
        "supplier": bool((model.get("supplier") or {}).get("name") or model.get("publisher")),
        "revision": bool(COMMIT_SHA.match(str(model.get("version", "")))),
        "license": bool(model.get("licenses")),
        "datasets": bool((card.get("modelParameters") or {}).get("datasets")),
        "use_cases": bool((card.get("considerations") or {}).get("useCases")),
        "file_hashes": bool(aibom_file_hashes(aibom)),
        "distribution": any(
            ref.get("type") == "distribution" for ref in model.get("externalReferences", []) if isinstance(ref, dict)
        ),
    }
    missing = [name for name in REQUIRED_AIBOM_FIELDS if not present[name]]
    score = round(100 * (len(REQUIRED_AIBOM_FIELDS) - len(missing)) / len(REQUIRED_AIBOM_FIELDS))
    return {"score": score, "missing": missing}


# --------------------------------------------------------------------------- #
# Checks (PV4-PV8)
# --------------------------------------------------------------------------- #

def verify_against_aibom(model_dir: Path, aibom: dict[str, Any]) -> dict[str, list[str]]:
    """Compare the directory with the approved AIBOM (PV4)."""
    expected = aibom_file_hashes(aibom)
    actual = hash_model_dir(model_dir)
    return {
        "missing": sorted(set(expected) - set(actual)),
        "unexpected": sorted(set(actual) - set(expected)),
        "changed": sorted(n for n in set(expected) & set(actual) if expected[n] != actual[n]),
    }


def _skeleton(name: str) -> str:
    """Collapse common lookalike substitutions for publisher comparison."""
    table = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "_": "-", ".": "-"})
    return re.sub(r"-+", "-", name.lower().translate(table)).strip("-")


def _edit_distance(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def check_origin(model_id: str, revision: str, policy: dict[str, Any]) -> list[str]:
    """Approved publisher, exact model allow-list and pinned commit (PV5)."""
    reasons: list[str] = []
    if not isinstance(model_id, str) or not MODEL_ID.match(model_id) or not model_id.isascii():
        return ["invalid_model_id"]
    if not COMMIT_SHA.match(revision or ""):
        reasons.append("revision_not_pinned")  # branch names like `main` move after approval
    publisher = model_id.split("/", 1)[0]
    approved = policy.get("approved_publishers", [])
    if publisher not in approved:
        lookalike = any(
            _skeleton(publisher) == _skeleton(a) or _edit_distance(publisher.lower(), a.lower()) <= 1
            for a in approved
        )
        reasons.append("lookalike_publisher" if lookalike else "unapproved_publisher")
    allowed_models = policy.get("approved_models")
    if allowed_models is not None:
        pins = {m.get("model_id"): m.get("revision") for m in allowed_models if isinstance(m, dict)}
        if model_id not in pins:
            reasons.append("model_not_allow_listed")
        elif pins[model_id] != revision:
            reasons.append("revision_not_approved")
    return reasons


def check_format(model_dir: Path) -> list[str]:
    """Only formats with no code-execution path are admitted (PV6)."""
    reasons = []
    for name in hash_model_dir(model_dir):
        suffix = Path(name).suffix.lower()
        if Path(name).name in ALLOWED_NAMES:
            continue
        if suffix in CODE_CAPABLE_SUFFIXES:
            reasons.append(f"code_capable_format:{name}")
        elif suffix not in ALLOWED_SUFFIXES:
            reasons.append(f"unknown_format:{name}")
    return reasons


def check_modelscan(evidence: dict[str, Any] | None) -> list[str]:
    """ModelScan JSON (PV7). A skipped file is not a scanned file; errors are failures."""
    if evidence is None:
        return ["modelscan_evidence_missing"]
    if not isinstance(evidence.get("issues"), list) or not isinstance(evidence.get("summary"), dict):
        return ["modelscan_evidence_malformed"]
    reasons = [f"modelscan_issue:{i.get('severity', '?')}" for i in evidence["issues"] if isinstance(i, dict)]
    if evidence.get("errors"):
        reasons.append("modelscan_scan_error")
    return reasons


def check_signature(evidence: dict[str, Any] | None, policy: dict[str, Any], digest: str) -> list[str]:
    """Recorded `model_signing verify` result (PV8).

    The verifier runs outside this module. Its record must show success, the
    exact identity and OIDC issuer pinned in policy, and the manifest digest of
    the same file set that this decision evaluates.
    """
    if evidence is None:
        return ["signature_evidence_missing"]
    reasons = []
    if evidence.get("exit_status") != 0:
        reasons.append("signature_invalid")
    signer = policy.get("signer", {})
    if not signer.get("identity") or evidence.get("identity") != signer.get("identity"):
        reasons.append("signer_identity_mismatch")
    if not signer.get("issuer") or evidence.get("issuer") != signer.get("issuer"):
        reasons.append("signer_issuer_mismatch")
    if evidence.get("manifest_sha256") != digest:
        reasons.append("signature_not_bound_to_these_files")
    return reasons


# --------------------------------------------------------------------------- #
# Decision (PV9, PV10)
# --------------------------------------------------------------------------- #

@dataclass
class Decision:
    """The admission outcome: allow, require_review or deny, the manifest digest it applies to, and why."""

    decision: str
    manifest_sha256: str | None
    deny_reasons: list[str] = field(default_factory=list)
    review_reasons: list[str] = field(default_factory=list)
    completeness: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """The decision record G6 reads (adapter model_admission), stamped with this tool's name and version."""
        return {"tool": TOOL_NAME, "version": TOOL_VERSION, **self.__dict__}


def evaluate_admission(
    model_dir: Path,
    aibom: dict[str, Any],
    policy: dict[str, Any],
    modelscan_evidence: dict[str, Any] | None,
    signature_evidence: dict[str, Any] | None,
) -> Decision:
    """Deny by default. `allow` only when every hard check passes and no review signal remains."""
    try:
        model = _model_component(aibom)
        actual = hash_model_dir(model_dir)
        digest = manifest_digest(actual)
    except ProvenanceError as error:
        return Decision("deny", None, [f"unevaluable:{error}"])

    deny: list[str] = []
    deny += check_origin(model.get("name", ""), model.get("version", ""), policy)
    diff = verify_against_aibom(model_dir, aibom)
    deny += [f"aibom_{kind}:{name}" for kind, names in diff.items() for name in names]
    deny += check_format(model_dir)
    deny += check_modelscan(modelscan_evidence)
    deny += check_signature(signature_evidence, policy, digest)

    score = completeness(aibom)
    review = []
    if score["score"] < int(policy.get("min_completeness", 100)):
        review.append(f"aibom_incomplete:{','.join(score['missing'])}")

    if deny:
        return Decision("deny", digest, deny, review, score)
    if review:
        return Decision("require_review", digest, [], review, score)
    return Decision("allow", digest, [], [], score)


def _load_json(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ProvenanceError(f"{path.name} must contain a JSON object")
    return data


def main(argv: list[str] | None = None) -> int:
    """Command line: aibom, digest, record-signature and admit. `admit` exits 0 only on allow;
    unreadable evidence is a deny, never an error that could be skipped."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_aibom = sub.add_parser("aibom", help="build a CycloneDX 1.6 ML-BOM for a local model directory")
    p_aibom.add_argument("--model-dir", type=Path, required=True)
    p_aibom.add_argument("--metadata", type=Path, required=True)
    p_aibom.add_argument("--timestamp", required=True, help="ISO-8601 time recorded in the BOM")
    p_aibom.add_argument("--out", type=Path, required=True)

    p_digest = sub.add_parser("digest", help="print the manifest digest to record with the signature")
    p_digest.add_argument("--model-dir", type=Path, required=True)

    p_record = sub.add_parser("record-signature", help="record a model_signing verify result bound to these files")
    p_record.add_argument("--model-dir", type=Path, required=True)
    p_record.add_argument("--exit-status", type=int, required=True)
    p_record.add_argument("--identity", required=True)
    p_record.add_argument("--issuer", required=True)
    p_record.add_argument("--signature-file", type=Path, required=True)
    p_record.add_argument("--out", type=Path, required=True)

    p_admit = sub.add_parser("admit", help="evaluate admission from recorded evidence")
    p_admit.add_argument("--model-dir", type=Path, required=True)
    p_admit.add_argument("--aibom", type=Path, required=True)
    p_admit.add_argument("--policy", type=Path, required=True)
    p_admit.add_argument("--modelscan", type=Path)
    p_admit.add_argument("--signature", type=Path)
    p_admit.add_argument("--out", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "aibom":
            bom = build_aibom(args.model_dir, _load_json(args.metadata) or {}, args.timestamp)
            args.out.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"out": str(args.out), "completeness": completeness(bom)}))
            return 0
        if args.command == "record-signature":
            record = {
                "tool": "model_signing",
                "exit_status": args.exit_status,
                "identity": args.identity,
                "issuer": args.issuer,
                "signature_sha256": _sha256_file(args.signature_file),
                "manifest_sha256": manifest_digest(hash_model_dir(args.model_dir)),
            }
            args.out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(record))
            return 0
        if args.command == "digest":
            print(manifest_digest(hash_model_dir(args.model_dir)))
            return 0
        decision = evaluate_admission(
            args.model_dir, _load_json(args.aibom) or {}, _load_json(args.policy) or {},
            _load_json(args.modelscan), _load_json(args.signature),
        ).as_dict()
    except (ProvenanceError, OSError, json.JSONDecodeError) as error:
        print(json.dumps({"decision": "deny", "deny_reasons": [f"unevaluable:{error}"]}))
        return 1
    text = json.dumps(decision, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if decision["decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
