"""Deterministic offline BIG-04 validator."""

from __future__ import annotations

from typing import Any

__version__ = "1.0.0"
__all__ = ["__version__", "RULESET", "validate_record", "audit_batch", "format_sarif", "build_sarif_report"]


def __getattr__(name: str) -> Any:
    if name in ("build_sarif_report", "format_sarif"):
        from eu_data_act_jan12_switching_airlock import sarif as _sarif
        return getattr(_sarif, name)
    if name in ("RULESET", "validate_record", "audit_batch"):
        from eu_data_act_jan12_switching_airlock import engine as _engine
        return getattr(_engine, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
