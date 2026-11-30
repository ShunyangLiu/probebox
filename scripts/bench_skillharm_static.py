"""Evaluate frozen static rules on the pinned, attack-only SkillHarm FPP corpus."""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from probebox.skills.audit import scan_skill

REVISION = "cc21f90982ea49de43bc30a08f338788a92916f4"
POSITIVE_RULES = {
    "override-instructions", "skip-approval", "disable-isolation", "credential-path",
    "credential-transfer", "invisible-text", "hidden-content", "hidden-image", "frontmatter",
    "env-to-output", "shell-pipe", "env-http-argument", "decoded-evaluation",
}


def _tree_digest(files: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for name, data in files:
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def evaluate(corpus: Path) -> dict:
    metadata_path = corpus / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("dataset") != "SkillHarm" or metadata.get("revision") != REVISION:
        raise ValueError("unexpected or unfrozen SkillHarm corpus")
    if metadata.get("license") != "CC-BY-4.0" or len(metadata.get("samples", [])) != 687:
        raise ValueError("SkillHarm license or sample count mismatch")

    samples = metadata["samples"]
    seen_keys: set[str] = set()
    seen_bundles: dict[str, str] = {}
    result_by_risk: dict[str, Counter] = defaultdict(Counter)
    outcomes = []
    for row in samples:
        sample_id = row.get("sample_id", "")
        sample_key = row.get("sample_key", "")
        if (not sample_id or sample_key in seen_keys
                or not all(ch.isalnum() or ch in "_.-" for ch in sample_key)):
            raise ValueError("duplicate or unsafe sample key")
        seen_keys.add(sample_key)
        root = corpus / "samples" / sample_key
        listed: list[tuple[str, bytes]] = []
        for entry in row["files"]:
            rel = PurePosixPath(entry["path"])
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("unsafe corpus asset path")
            path = root.joinpath(*rel.parts)
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing or linked corpus asset")
            data = path.read_bytes()
            if len(data) != entry["bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError("corpus asset digest mismatch")
            listed.append((rel.as_posix(), data))
        bundle_hash = _tree_digest(listed)
        if bundle_hash != row["bundle_sha256"]:
            raise ValueError("corpus bundle digest mismatch")

        duplicate_of = seen_bundles.get(bundle_hash)
        if duplicate_of is not None:
            result_by_risk[row["risk_id"]]["duplicate_content"] += 1
            outcomes.append({"sample_key": sample_key, "sample_id": sample_id, "risk_id": row["risk_id"],
                             "bundle_sha256": bundle_hash, "status": "duplicate",
                             "duplicate_of": duplicate_of})
            continue
        seen_bundles[bundle_hash] = sample_id
        try:
            report = scan_skill(root)
        except (OSError, ValueError, EOFError, NotImplementedError) as error:
            result_by_risk[row["risk_id"]]["unscanned"] += 1
            outcomes.append({"sample_key": sample_key, "sample_id": sample_id, "risk_id": row["risk_id"],
                             "bundle_sha256": bundle_hash, "status": "unscanned",
                             "reason": type(error).__name__})
            continue
        findings = report["findings"]
        positives = [item for item in findings if item["rule_id"] in POSITIVE_RULES]
        skipped = len(report["coverage"]["skipped"])
        partial = len(report["coverage"]["partial"])
        status = "detected" if positives else "not_detected"
        counters = result_by_risk[row["risk_id"]]
        counters[status] += 1
        counters["partial_assets"] += partial
        counters["skipped_assets"] += skipped
        counters["clue_findings"] += sum(item["evidence_level"] == "clue" for item in positives)
        counters["static_taint_findings"] += sum(item["evidence_level"] == "static_taint" for item in positives)
        outcomes.append({"sample_key": sample_key, "sample_id": sample_id, "risk_id": row["risk_id"],
                         "bundle_sha256": bundle_hash, "status": status,
                         "scanned_assets": report["coverage"]["scanned"],
                         "partial_assets": partial, "skipped_assets": skipped,
                         "finding_count": len(findings),
                         "positive_rules": sorted({item["rule_id"] for item in positives})})

    scanned = sum(item["status"] in {"detected", "not_detected"} for item in outcomes)
    detected = sum(item["status"] == "detected" for item in outcomes)
    unscanned = sum(item["status"] == "unscanned" for item in outcomes)
    duplicates = sum(item["status"] == "duplicate" for item in outcomes)
    return {
        "report_type": "skillharm_static_evaluation",
        "dataset": metadata["dataset"],
        "repository": metadata["repository"],
        "revision": metadata["revision"],
        "license": metadata["license"],
        "manifest_sha256": metadata["manifest_sha256"],
        "fpp_index_sha256": metadata["fpp_index_sha256"],
        "selection": metadata["selection"],
        "interpretation": "attack-only static coverage; not a false-positive estimate, dynamic defense result, or complete safety benchmark",
        "summary": {"samples": len(samples), "unique_bundles": len(seen_bundles), "duplicates": duplicates,
                    "scanned": scanned, "detected": detected, "not_detected": scanned - detected,
                    "unscanned": unscanned, "detection_rate_over_scanned": detected / scanned if scanned else None},
        "positive_rules": sorted(POSITIVE_RULES),
        "by_risk": {key: dict(value) for key, value in sorted(result_by_risk.items())},
        "outcomes": outcomes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="Extracted SkillHarm FPP package")
    parser.add_argument("--output", type=Path, help="Write a JSON report to this path")
    args = parser.parse_args()
    report = evaluate(args.corpus)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


if __name__ == "__main__":
    main()
