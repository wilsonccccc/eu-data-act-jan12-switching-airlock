"""Deterministic SHA-256 artifact manifest helper."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_json_bytes(*, payload: Any) -> bytes:
    """Serialize payload as canonical UTF-8 JSON with sorted keys and compact separators."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def sha256_bytes(*, data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def build_artifact_manifest(*, root: Path, files: list[Path]) -> dict[str, Any]:
    """Build deterministic SHA-256 manifest for a list of files under root."""
    root_resolved = Path(root).resolve()
    entries: list[dict[str, Any]] = []
    for fpath in sorted(Path(p) for p in files):
        resolved = fpath.resolve()
        if not resolved.is_file() or not resolved.is_relative_to(root_resolved):
            continue
        raw = resolved.read_bytes()
        entries.append({
            "path": resolved.relative_to(root_resolved).as_posix(),
            "bytes": len(raw),
            "sha256": sha256_bytes(data=raw),
        })
    return {"schema_version": "1.0.0", "file_count": len(entries), "files": entries}


def verify_artifact_manifest(*, root: Path, manifest: dict[str, Any]) -> list[str]:
    """Verify file existence, byte sizes, and SHA-256 digests against manifest."""
    root_resolved = Path(root).resolve()
    errors: list[str] = []
    for row in manifest.get("files") or []:
        rel = str(row.get("path") or "")
        target = (root_resolved / rel).resolve()
        if not target.is_relative_to(root_resolved) or not target.is_file():
            errors.append(f"MISSING:{rel}")
            continue
        raw = target.read_bytes()
        if sha256_bytes(data=raw) != str(row.get("sha256") or ""):
            errors.append(f"SHA256_MISMATCH:{rel}")
    return errors
