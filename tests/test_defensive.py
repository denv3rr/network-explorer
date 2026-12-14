from datetime import datetime, timezone

import pentest_tools
from outbound_testing import clamp_outbound_rate


def test_cookie_flags_ignore_the_cookie_value():
    issues = pentest_tools._cookie_findings(["session=securetoken; Path=/"])
    assert "Set-Cookie missing Secure" in issues
    assert "Set-Cookie missing HttpOnly" in issues
    assert "Set-Cookie missing SameSite" in issues
    assert pentest_tools._cookie_findings(["id=1; Secure; HttpOnly; SameSite=Lax"]) == []


def test_certificate_time_is_locale_independent_and_reports_age():
    summary = pentest_tools._cert_summary(
        {
            "notAfter": "Jun 15 12:00:00 2020 GMT",
            "issuer": ((("organizationName", "Example CA"),),),
        },
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    assert summary["issuer"] == "Example CA"
    assert summary["days_remaining"] < 0
    assert summary["valid"] is False
    assert summary["expired"] is True


def test_header_check_prefers_https_without_changing_callers_url(monkeypatch):
    calls = []

    def fake(url, session):
        calls.append(url)
        if url.startswith("https://"):
            return {"target": url, "headers": {}, "missing_security": [], "cookie_issues": []}
        return {"error": "http should not be used when https works"}

    monkeypatch.setattr(pentest_tools, "analyze_web_headers", fake)
    result = pentest_tools._assess_web("http://example.com", None)
    assert calls == ["https://example.com"]
    assert "HTTPS" in result["scheme_note"]


def test_outbound_rate_is_capped():
    assert clamp_outbound_rate(None) == 0.5
    assert clamp_outbound_rate(0) == 0.5
    assert clamp_outbound_rate(-4) == 0.5
    assert clamp_outbound_rate(2) == 2
    assert clamp_outbound_rate(100) == 5
