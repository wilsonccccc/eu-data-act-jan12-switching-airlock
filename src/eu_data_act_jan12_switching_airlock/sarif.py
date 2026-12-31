"""Deterministic SARIF 2.1.0 report builder."""

from __future__ import annotations

from typing import Any

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
DEFAULT_TOOL_NAME = "eu-data-act-jan12-switching-airlock"
DEFAULT_TOOL_VERSION = "1.0.1"


def _normalize_sarif_finding(*, finding: dict[str, Any], record_idx: int) -> dict[str, Any]:
    """Normalize either a SARIF-shaped finding dict or a field/code finding dict."""
    if "ruleId" in finding:
        msg = finding.get("message")
        msg_obj = msg if isinstance(msg, dict) else {"text": str(msg or "Validation discrepancy")}
        level = str(finding.get("level") or "warning").lower()
        if level not in ("error", "warning", "note", "none"):
            level = "warning"
        locs = finding.get("locations")
        if not isinstance(locs, list) or not locs:
            locs = [{"logicalLocations": [{"name": f"record[{record_idx}].$"}]}]
        return {
            "ruleId": str(finding.get("ruleId") or "RULE_VIOLATION"),
            "level": level,
            "message": msg_obj,
            "locations": locs,
        }
    sev = str(finding.get("severity") or "ERROR").upper()
    level = "error" if sev == "ERROR" else ("warning" if sev == "WARNING" else "note")
    field = str(finding.get("field") or "$")
    hint = str(finding.get("fix_hint") or finding.get("message") or "Validation discrepancy")
    return {
        "ruleId": str(finding.get("code") or "RULE_VIOLATION"),
        "level": level,
        "message": {"text": f"{field}: {hint}"},
        "locations": [{"logicalLocations": [{"name": f"record[{record_idx}].{field}"}]}],
    }


def build_sarif_report(
    *,
    results: list[dict[str, Any]],
    tool_name: str = DEFAULT_TOOL_NAME,
    tool_version: str = DEFAULT_TOOL_VERSION,
    information_uri: str = "https://godparticle.dev",
) -> dict[str, Any]:
    """Render deterministic SARIF 2.1.0 envelope with $schema, version, and runs."""
    sarif_results: list[dict[str, Any]] = []
    for idx, res in enumerate(results or []):
        if not isinstance(res, dict):
            continue
        if "findings" in res:
            for finding in res.get("findings") or []:
                if isinstance(finding, dict):
                    sarif_results.append(_normalize_sarif_finding(finding=finding, record_idx=idx))
        elif "ruleId" in res or "code" in res:
            sarif_results.append(_normalize_sarif_finding(finding=res, record_idx=idx))
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": tool_version,
                    "informationUri": information_uri,
                }
            },
            "results": sarif_results,
        }],
    }


def format_sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Convenience wrapper emitting SARIF 2.1.0 envelope for evaluated record results."""
    return build_sarif_report(results=results)
