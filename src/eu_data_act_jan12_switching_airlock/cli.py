"""Offline command-line interface with deterministic exit codes and --sarif-out support."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from eu_data_act_jan12_switching_airlock.sarif import format_sarif


def _load_engine_api() -> tuple[dict[str, Any], Any, Any, Any]:
    from eu_data_act_jan12_switching_airlock import engine as _engine
    sarif_fn = getattr(_engine, "format_sarif", format_sarif)
    return _engine.RULESET, _engine.validate_record, _engine.audit_batch, sarif_fn


def _normalize_record_result(raw: Any, *, record: Any = None) -> dict[str, Any]:
    """Normalize tuple (valid, findings) or dict record validation outputs into a result dict."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (tuple, list)) and len(raw) == 2:
        is_valid = bool(raw[0])
        findings = list(raw[1] or [])
        rec_id = record.get("record_id") if isinstance(record, dict) else None
        return {
            "record_id": rec_id,
            "valid": is_valid,
            "findings_count": len(findings),
            "findings": findings,
        }
    return {"record_id": None, "valid": False, "findings_count": 0, "findings": []}


def main(argv: list[str] | None = None) -> int:
    """Run offline deterministic compliance validation CLI."""
    parser = argparse.ArgumentParser(prog="eu-data-act-jan12-switching-airlock-cli", description="Offline deterministic validator")
    parser.add_argument("--rules", action="store_true", help="Print ruleset JSON")
    parser.add_argument("--record-json", help="Inline JSON record payload")
    parser.add_argument("--batch-file", type=Path, help="Path to JSON array of records")
    parser.add_argument("--format", choices=("json", "sarif"), default="json", help="Stdout output format")
    parser.add_argument("--sarif-out", type=Path, help="Write deterministic SARIF 2.1.0 report to path")
    args = parser.parse_args(argv)
    ruleset, validate_record_fn, audit_batch_fn, sarif_fn = _load_engine_api()
    if args.rules:
        print(json.dumps(ruleset))
        return 0
    if args.record_json:
        payload = json.loads(args.record_json)
        res = _normalize_record_result(validate_record_fn(payload), record=payload)
        sarif_doc = sarif_fn([res])
        if args.sarif_out:
            args.sarif_out.write_text(json.dumps(sarif_doc) + "\n", encoding="utf-8")
        out_obj = sarif_doc if args.format == "sarif" else res
        print(json.dumps(out_obj))
        return 0 if res.get("valid") else 2
    if args.batch_file:
        data = json.loads(args.batch_file.read_text(encoding="utf-8"))
        res = audit_batch_fn(data)
        sarif_doc = (
            res["sarif"]
            if isinstance(res, dict) and isinstance(res.get("sarif"), dict)
            else sarif_fn(res.get("results", []))
        )
        if args.sarif_out:
            args.sarif_out.write_text(json.dumps(sarif_doc) + "\n", encoding="utf-8")
        out_obj = sarif_doc if args.format == "sarif" else res
        print(json.dumps(out_obj))
        return 0
    print(json.dumps({"rules_count": len(ruleset.get("rules", [])), "status": "ready"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
