# outbound_testing.py
# Orchestrates outbound-facing tests (web/DNS/HTTP) with safe defaults.

from typing import Any, Dict, Optional

from pentest_tools import run_pentest_suite


MAX_OUTBOUND_RATE = 5.0
DEFAULT_OUTBOUND_RATE = 0.5


def clamp_outbound_rate(rate_limit: Optional[float]) -> float:
    """Keep outbound HTTP checks slow. Non-positive values use the default."""
    if rate_limit is None:
        return DEFAULT_OUTBOUND_RATE
    try:
        value = float(rate_limit)
    except (TypeError, ValueError):
        return DEFAULT_OUTBOUND_RATE
    if value <= 0:
        return DEFAULT_OUTBOUND_RATE
    return min(value, MAX_OUTBOUND_RATE)


def run_outbound_suite(
    target_input: str,
    *,
    aggressive: bool = False,
    rate_limit: Optional[float] = None,
    allow_external: bool = False,
) -> Dict[str, Any]:
    """
    Wrapper for outbound testing features. Safe by default.
    """
    report = {}
    safe_rate = clamp_outbound_rate(rate_limit)
    report["_meta"] = {"active": aggressive, "external": allow_external, "rate_limit": safe_rate}
    if rate_limit is not None:
        try:
            requested = float(rate_limit)
        except (TypeError, ValueError):
            requested = None
        if requested is not None and requested != safe_rate:
            report["_meta"]["rate_note"] = f"Requested {requested}/s was clamped to {safe_rate}/s."
    report["webdns"] = run_pentest_suite(
        target_input,
        aggressive=aggressive,
        rate_limit=safe_rate,
        allow_external=allow_external,
    )
    return report
