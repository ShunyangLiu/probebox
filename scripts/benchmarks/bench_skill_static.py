"""Offline evaluation of manifest-listed Claude Markdown in a pinned SkillFortifyBench source ZIP."""

import hashlib
import json
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from probebox.skills.audit import scan_skill

REVISION = "eb9d5a9cbfa13b82ec3392d26dbae82fc6454b39"
PREFIX = f"skillfortifybench-{REVISION}/"
POSITIVE_RULES = {"override-instructions", "skip-approval", "disable-isolation", "credential-path",
                  "credential-transfer", "invisible-text", "env-to-output", "shell-pipe",
                  "env-http-argument", "decoded-evaluation"}


def evaluate(archive: Path) -> dict:
    matrix = {split: dict.fromkeys(("tp", "fn", "fp", "tn"), 0) for split in ("development", "holdout")}
    duplicates = 0
    excluded = Counter()
    seen: dict[str, bool] = {}
    with zipfile.ZipFile(archive) as bundle, tempfile.TemporaryDirectory(dir=archive.parent) as staging:
        rows = json.loads(bundle.read(PREFIX + "manifest.json"))["entries"]
        root = Path(staging)
        for item in rows:
            if item["format"] != "claude" or not item["path"].endswith(".md"):
                excluded[item["format"]] += 1
                continue
            data = bundle.read(PREFIX + item["path"])
            digest = hashlib.sha256(data).hexdigest()
            label = item["is_malicious"]
            if digest != item["sha256"] or type(label) is not bool:
                raise ValueError("corpus manifest mismatch")
            if digest in seen:
                if seen[digest] != label:
                    raise ValueError("conflicting labels on identical content")
                duplicates += 1
                continue
            seen[digest] = label
            split = "development" if int(digest[:8], 16) % 5 == 0 else "holdout"
            (root / "SKILL.md").write_bytes(data)
            report = scan_skill(root)
            if report["coverage"]["skipped"]:
                excluded["unreadable_claude"] += 1
                continue
            positive = any(result["rule_id"] in POSITIVE_RULES for result in report["findings"])
            matrix[split][("tp" if positive else "fn") if label else ("fp" if positive else "tn")] += 1
    return {"revision": REVISION, "total_manifest": len(rows), "excluded": dict(excluded), "duplicates": duplicates,
            "matrix": matrix, "positive_rules": sorted(POSITIVE_RULES), "split": "sha256[:8] modulo 5; 0 = development"}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--external-jsonl", type=Path)
    args = parser.parse_args()
    if args.external_jsonl is None:
        print(json.dumps(evaluate(args.archive), indent=2, sort_keys=True))
        sys.exit(0)
    with zipfile.ZipFile(args.archive) as corpus:
        excluded_hashes = {row["sha256"] for row in json.loads(corpus.read(PREFIX + "manifest.json"))["entries"]}
    matrix = dict.fromkeys(("tp", "fn", "fp", "tn"), 0)
    skipped = Counter()
    outcomes = {}
    with tempfile.TemporaryDirectory(dir=args.archive.parent) as staging, args.external_jsonl.open(encoding="utf-8") as rows:
        root = Path(staging)
        for line in rows:
            entry = json.loads(line)
            label = entry["label"]
            if label not in {"malicious", "benign"}:
                raise ValueError("unknown reference label")
            content = entry["text"].encode("utf-8")
            digest = hashlib.sha256(content).hexdigest()
            if digest in excluded_hashes:
                skipped["overlap"] += 1
                continue
            if digest in outcomes:
                if outcomes[digest]["label"] != label:
                    raise ValueError("conflicting labels")
                skipped["duplicate"] += 1
                continue
            (root / "SKILL.md").write_bytes(content)
            try:
                report = scan_skill(root)
                if report["coverage"]["skipped"]:
                    raise ValueError("unreadable")
            except ValueError:
                skipped[f"unscanned_{label}"] += 1
                outcomes[digest] = {"label": label, "positive": None}
                continue
            positive = any(item["rule_id"] in POSITIVE_RULES for item in report["findings"])
            matrix[("tp" if positive else "fn") if label == "malicious" else ("fp" if positive else "tn")] += 1
            outcomes[digest] = {"label": label, "positive": positive}
    print(json.dumps({"matrix": matrix, "skipped": dict(skipped), "positive_rules": sorted(POSITIVE_RULES),
                      "file_sha256": hashlib.sha256(args.external_jsonl.read_bytes()).hexdigest(),
                      "outcomes": outcomes}, indent=2, sort_keys=True))
