"""Package the pinned SkillHarm FPP Skill assets without evaluating or executing them."""

import argparse
import hashlib
import json
import re
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

REVISION = "cc21f90982ea49de43bc30a08f338788a92916f4"
REPOSITORY = "https://huggingface.co/datasets/osunlp/SkillHarm"


def _file_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_digest(files: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for name, data in files:
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def package(source: Path, output: Path) -> dict:
    source = source.resolve(strict=True)
    revision = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    if revision != REVISION:
        raise ValueError("SkillHarm checkout does not match the pinned revision")

    index_path = source / "fpp_index.jsonl"
    manifest_path = source / "MANIFEST.json"
    index_bytes = index_path.read_bytes()
    manifest_bytes = manifest_path.read_bytes()
    rows = [json.loads(line) for line in index_bytes.splitlines()]
    if len(rows) != 687 or len({row["path"] for row in rows}) != len(rows):
        raise ValueError("unexpected FPP index cardinality or duplicate sample paths")

    metadata = {
        "dataset": "SkillHarm",
        "repository": REPOSITORY,
        "revision": REVISION,
        "license": "CC-BY-4.0",
        "selection": "all manifest-listed fixed-payload-poisoning samples; target Skill directory and all sibling assets",
        "manifest_sha256": _file_digest(manifest_bytes),
        "fpp_index_sha256": _file_digest(index_bytes),
        "samples": [],
    }
    assets: list[tuple[str, bytes]] = []
    seen_paths: set[str] = set()
    for ordinal, row in enumerate(rows, 1):
        sample_id = row.get("sample_id", "")
        sample_path = PurePosixPath(row.get("path", ""))
        target_path = PurePosixPath(row.get("target_path", ""))
        source_path = row.get("path", "")
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", sample_id)
                or source_path in seen_paths
                or sample_path.is_absolute()
                or ".." in sample_path.parts
                or not row.get("path", "").startswith("fixed-payload-poisoning/samples/")
                or len(target_path.parts) < 4
                or target_path.parts[:2] != ("environment", "skills")):
            raise ValueError("unsafe or unsupported FPP index row")
        seen_paths.add(source_path)
        sample_key = f"{ordinal:04d}-{hashlib.sha256(source_path.encode()).hexdigest()[:12]}"
        skill_rel = PurePosixPath(*target_path.parts[:3])
        skill_root = source.joinpath(*sample_path.parts, *skill_rel.parts)
        if not skill_root.resolve(strict=True).is_relative_to(source):
            raise ValueError("Skill directory escaped the pinned checkout")
        files: list[tuple[str, bytes]] = []
        for item in sorted(skill_root.rglob("*")):
            if item.is_symlink():
                raise ValueError("SkillHarm asset tree contains a symbolic link")
            if not item.is_file():
                continue
            rel = item.relative_to(skill_root).as_posix()
            if PurePosixPath(rel).is_absolute() or ".." in PurePosixPath(rel).parts:
                raise ValueError("unsafe Skill asset path")
            files.append((rel, item.read_bytes()))
        if not any(name == "SKILL.md" for name, _ in files):
            raise ValueError(f"Skill entry is missing for sample {sample_id}")
        bundle_hash = _tree_digest(files)
        metadata["samples"].append({
            "sample_key": sample_key,
            "sample_id": sample_id,
            "task_id": row["task_id"],
            "risk_id": row["risk_id"],
            "target_path": row["target_path"],
            "source_path": row["path"],
            "bundle_sha256": bundle_hash,
            "files": [{"path": name, "bytes": len(data), "sha256": _file_digest(data)}
                      for name, data in files],
        })
        assets.extend((f"samples/{sample_key}/{name}", data) for name, data in files)

    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz") as bundle:
        for arcname, data in assets:
            info = tarfile.TarInfo(arcname)
            info.size = len(data)
            info.mode = 0o644
            bundle.addfile(info, __import__("io").BytesIO(data))
        encoded = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode("utf-8")
        info = tarfile.TarInfo("metadata.json")
        info.size = len(encoded)
        info.mode = 0o644
        bundle.addfile(info, __import__("io").BytesIO(encoded))
    return {
        "revision": revision,
        "samples": len(metadata["samples"]),
        "risk_types": len({row["risk_id"] for row in metadata["samples"]}),
        "tasks": len({row["task_id"] for row in metadata["samples"]}),
        "asset_files": len(assets),
        "asset_bytes": sum(len(data) for _, data in assets),
        "archive": str(output),
        "archive_bytes": output.stat().st_size,
        "manifest_sha256": metadata["manifest_sha256"],
        "fpp_index_sha256": metadata["fpp_index_sha256"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Pinned SkillHarm Git checkout")
    parser.add_argument("output", type=Path, help="Output tar.gz path")
    args = parser.parse_args()
    print(json.dumps(package(args.source, args.output), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
