"""EU Data Act switching airlock validator."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import date, timedelta
from typing import Any, Dict, List, Tuple

try:
    from eu_data_act_jan12_switching_airlock.sarif import format_sarif
except ImportError:  # pragma: no cover - fallback for isolated test harnesses
    SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

    def format_sarif(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "$schema": SARIF_SCHEMA_URI,
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "eu-data-act-airlock"}}, "results": findings}
            ],
        }


RULESET: Dict[str, str] = {
    "DA-ACT-ART23-MANIFEST-COMPLETE": (
        "Article 23 SaaS export manifest must enumerate all data categories and retention windows."
    ),
    "DA-ACT-ART25-NOTICE-WINDOWS": (
        "Article 25 requires <=2 months notice, >=30d transition, >=30d retrieval."
    ),
    "DA-ACT-ART29-ZERO-EGRESS-BILLING": (
        "Article 29 prohibits zero-egress billing SKUs post-cliff without explicit waiver."
    ),
}

EXAMPLE_VALID_RECORD: Dict[str, Any] = {
    "record_id": "rec-001",
    "effective_cliff": "2027-01-12",
    "manifest": {
        "data_categories": ["customer_records", "telemetry"],
        "retention_windows_days": {"customer_records": 365, "telemetry": 90},
        "export_format": "json-lines",
    },
    "contract_metadata": {
        "notice_months": 2.0,
        "transition_days": 45,
        "retrieval_days": 60,
    },
    "billing_skus": [
        {"sku_id": "SKU-A", "egress_tier": "standard"},
        {"sku_id": "SKU-B", "egress_tier": "premium"},
    ],
}

_FORBIDDEN_SKU_TERMS = ("zero-egress", "no-egress", "flat-rate-zero")


def _parse_iso_date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_record(record: Dict[str, Any]) -> Tuple[bool, List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []

    def add(rule_id: str, message: str, severity: str = "warning") -> None:
        findings.append(
            {
                "ruleId": rule_id,
                "message": {"text": message},
                "level": severity,
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": record.get("record_id", "unknown")}
                        }
                    }
                ],
            }
        )

    if not isinstance(record, dict):
        return False, [{"ruleId": "DA-ACT-STRUCTURE", "message": {"text": "Record must be a mapping."}, "level": "error"}]

    cliff = _parse_iso_date(record.get("effective_cliff"))
    expected_cliff = date(2027, 1, 12)
    if cliff is None:
        add("DA-ACT-ART25-NOTICE-WINDOWS", "Missing or invalid effective_cliff ISO date.", "error")
    elif cliff != expected_cliff:
        add("DA-ACT-ART25-NOTICE-WINDOWS", f"Effective cliff {cliff.isoformat()} does not match statutory 2027-01-12.", "warning")

    manifest = record.get("manifest")
    if not isinstance(manifest, dict):
        add("DA-ACT-ART23-MANIFEST-COMPLETE", "Manifest object missing; Article 23 completeness cannot be verified.", "error")
    else:
        categories = manifest.get("data_categories")
        windows = manifest.get("retention_windows_days")
        export_format = str(manifest.get("export_format", "")).strip().lower()

        if not isinstance(categories, list) or len(categories) == 0:
            add("DA-ACT-ART23-MANIFEST-COMPLETE", "data_categories must be a non-empty list.", "error")
        elif any(not isinstance(c, str) or not c.strip() for c in categories):
            add("DA-ACT-ART23-MANIFEST-COMPLETE", "Each data category must be a non-empty string.", "warning")

        if not isinstance(windows, dict) or not windows:
            add("DA-ACT-ART23-MANIFEST-COMPLETE", "retention_windows_days mapping is required.", "error")
        else:
            uncovered = set(categories) - set(windows.keys()) if isinstance(categories, list) else set()
            if uncovered:
                add(
                    "DA-ACT-ART23-MANIFEST-COMPLETE",
                    f"Retention window missing for categories: {sorted(uncovered)}",
                    "warning",
                )
            invalid_window = [k for k, v in windows.items() if not _is_number(v) or v <= 0]
            if invalid_window:
                add("DA-ACT-ART23-MANIFEST-COMPLETE", f"Invalid retention days for: {invalid_window}", "warning")

        if export_format not in {"json-lines", "csv", "parquet", "xml"}:
            add("DA-ACT-ART23-MANIFEST-COMPLETE", "export_format must be one of json-lines/csv/parquet/xml.", "warning")

    contract = record.get("contract_metadata")
    if not isinstance(contract, dict):
        add("DA-ACT-ART25-NOTICE-WINDOWS", "contract_metadata object missing; Article 25 windows unverifiable.", "error")
    else:
        notice_months = contract.get("notice_months")
        transition_days = contract.get("transition_days")
        retrieval_days = contract.get("retrieval_days")

        if _is_number(notice_months) and notice_months > 2.0:
            add("DA-ACT-ART25-NOTICE-WINDOWS", f"Notice period {notice_months} months exceeds statutory <=2 month cap.", "warning")
        elif not _is_number(notice_months):
            add("DA-ACT-ART25-NOTICE-WINDOWS", "notice_months must be numeric.", "error")

        if _is_number(transition_days) and transition_days < 30:
            add("DA-ACT-ART25-NOTICE-WINDOWS", f"Transition window {transition_days}d is below the >=30d floor.", "warning")
        elif not _is_number(transition_days):
            add("DA-ACT-ART25-NOTICE-WINDOWS", "transition_days must be numeric.", "error")

        if _is_number(retrieval_days) and retrieval_days < 30:
            add("DA-ACT-ART25-NOTICE-WINDOWS", f"Retrieval window {retrieval_days}d is below the >=30d floor.", "warning")
        elif not _is_number(retrieval_days):
            add("DA-ACT-ART25-NOTICE-WINDOWS", "retrieval_days must be numeric.", "error")

    skus = record.get("billing_skus")
    if isinstance(skus, list):
        for idx, sku in enumerate(skus):
            if not isinstance(sku, dict):
                continue
            tier = str(sku.get("egress_tier", "")).strip().lower()
            label = str(sku.get("sku_id", f"index-{idx}"))
            if any(term in tier for term in _FORBIDDEN_SKU_TERMS) or re.search(r"\bzero[-_ ]?egress\b", tier):
                add(
                    "DA-ACT-ART29-ZERO-EGRESS-BILLING",
                    f"SKU {label} uses a zero-egress billing tier prohibited post-cliff without waiver.",
                    "warning",
                )

    return len(findings) == 0, findings


def build_audit_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    ok, findings = validate_record(record)
    sarif = format_sarif(findings)
    payload: Dict[str, Any] = {"valid": ok, "sarif": sarif, "record_id": record.get("record_id")}
    try:
        payload["canonical_hash"] = hashlib.sha256(
            json.dumps(record, sort_keys=True).encode("utf-8")
        ).hexdigest()
    except Exception:
        pass
    return payload
