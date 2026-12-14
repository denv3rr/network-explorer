import json
from datetime import date

from cases import (
    apply_suppressions,
    cases_for_host,
    diff_findings,
    load_suppressions,
    parse_interval,
    resolve_diff_pair,
    write_case,
)
from report import build_findings, decide_exit_code


def test_loopback_listener_is_informational():
    findings = build_findings(
        [
            {
                "module": "ports",
                "result": {
                    "127.0.0.1": {
                        "protocol": "tcp",
                        "open_ports": {445: "System"},
                        "listeners": [
                            {
                                "protocol": "tcp",
                                "address": "127.0.0.1",
                                "port": 445,
                                "pid": 4,
                                "process": "System",
                                "exposure": "local",
                            }
                        ],
                    }
                },
            }
        ]
    )
    assert findings[0]["id"] == "NEX-LISTEN-445"
    assert findings[0]["severity"] == "info"
    assert "loopback" in findings[0]["title"].lower()


def test_lan_listener_keeps_the_exposure_severity():
    findings = build_findings(
        [
            {
                "module": "listeners",
                "result": {
                    "host": "lab",
                    "listeners": [
                        {
                            "protocol": "tcp",
                            "address": "0.0.0.0",
                            "port": 445,
                            "pid": 4,
                            "process": "System",
                            "exposure": "all",
                        }
                    ],
                },
            }
        ]
    )
    assert findings[0]["severity"] == "medium"
    assert findings[0]["subject"] == "lab"
    assert "0.0.0.0" in findings[0]["evidence"]


def test_suppressions_and_diff(tmp_path):
    path = tmp_path / "suppress.json"
    path.write_text(
        json.dumps(
            {
                "suppress": [
                    {"id": "NEX-LISTEN-445", "subject": "lab", "reason": "expected", "until": "2027-01-01"},
                    {"id": "NEX-OS-FW-OFF", "until": "2020-01-01"},
                ]
            }
        ),
        encoding="utf-8",
    )
    rules = load_suppressions(str(path))
    findings = [
        {"id": "NEX-LISTEN-445", "subject": "lab", "severity": "high", "title": "smb"},
        {"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "high", "title": "firewall"},
    ]
    apply_suppressions(findings, rules, today=date(2026, 10, 15))
    assert findings[0]["suppressed"] is True
    assert findings[0]["suppression_reason"] == "expected"
    assert "suppressed" not in findings[1]
    assert decide_exit_code(strict=True, findings=findings, write_failed=False) == 1
    findings[1]["suppressed"] = True
    assert decide_exit_code(strict=True, findings=findings, write_failed=False) == 0
    changes = diff_findings(
        [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "title": "old"}],
        [{"id": "NEX-LISTEN-445", "subject": "lab", "title": "new"}],
    )
    assert changes["added"][0]["id"] == "NEX-LISTEN-445"
    assert changes["resolved"][0]["id"] == "NEX-OS-FW-OFF"
    assert changes["changed"] == []


def test_diff_reports_a_worsening_finding():
    changes = diff_findings(
        [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "medium", "title": "partial", "detail": "one profile"}],
        [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "high", "title": "off", "detail": "all profiles"}],
    )
    assert changes["added"] == []
    assert changes["resolved"] == []
    assert changes["unchanged"] == []
    assert changes["changed"][0]["before"]["severity"] == "medium"
    assert changes["changed"][0]["after"]["severity"] == "high"


def test_evidence_only_difference_stays_unchanged():
    changes = diff_findings(
        [{"id": "NEX-LISTEN-445", "subject": "lab", "severity": "medium", "title": "smb", "detail": "listening", "evidence": "pid 4"}],
        [{"id": "NEX-LISTEN-445", "subject": "lab", "severity": "medium", "title": "smb", "detail": "listening", "evidence": "pid 8"}],
    )
    assert changes["changed"] == []
    assert changes["unchanged"][0]["evidence"] == "pid 8"


def test_case_order_survives_mixed_timestamp_shapes(tmp_path):
    write_case(
        {
            "generated": "2026-12-01T00:00:00Z",
            "modules": [{"module": "network", "result": {"hostname": "lab"}}],
            "findings": [{"id": "NEW", "title": "december"}],
        },
        str(tmp_path),
    )
    write_case(
        {
            "generated": "20260101T000000Z",
            "modules": [{"module": "network", "result": {"hostname": "lab"}}],
            "findings": [{"id": "OLD", "title": "january"}],
        },
        str(tmp_path),
    )
    newest = cases_for_host(str(tmp_path), "lab")[-1]
    assert newest["generated"].startswith("2026-12-01")


def test_action_wording_is_not_a_match_change():
    base = {
        "id": "NEX-OS-FW-OFF",
        "subject": "firewall",
        "severity": "high",
        "title": "off",
        "detail": "off",
        "action": "Turn it on",
    }
    other = dict(base)
    other["action"] = "Turn the firewall on in Windows Security."
    changes = diff_findings([base], [other])
    assert changes["changed"] == []
    assert changes["unchanged"][0]["action"].startswith("Turn the firewall")


def test_case_list_counts_what_needs_attention(tmp_path):
    write_case(
        {
            "generated": "2026-10-15T19:00:00Z",
            "modules": [{"module": "network", "result": {"hostname": "lab"}}],
            "findings": [
                {"id": "A", "severity": "high", "title": "a", "suppressed": True},
                {"id": "B", "severity": "medium", "title": "b"},
                {"id": "C", "severity": "info", "title": "c"},
            ],
        },
        str(tmp_path),
    )
    row = cases_for_host(str(tmp_path), "lab")[-1]
    assert row["high"] == 0
    assert row["attention"] == 1
    assert row["findings"] == 3


def test_bad_suppression_date_is_rejected_and_does_not_hide(tmp_path):
    path = tmp_path / "suppress.json"
    path.write_text(
        json.dumps({"suppress": [{"id": "NEX-OS-FW-OFF", "until": "2027/01/01"}]}),
        encoding="utf-8",
    )
    try:
        load_suppressions(str(path))
    except ValueError as exc:
        assert "YYYY-MM-DD" in str(exc)
    else:
        raise AssertionError("expected ValueError")
    findings = [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "high", "title": "firewall"}]
    apply_suppressions(findings, [{"id": "NEX-OS-FW-OFF", "until": "next week"}], today=date(2026, 10, 15))
    assert "suppressed" not in findings[0]


def test_interval_and_default_diff_pair(tmp_path):
    assert parse_interval("15m") == 900
    assert parse_interval("1h") == 3600
    try:
        parse_interval("10s")
    except ValueError as exc:
        assert "30" in str(exc)
    else:
        raise AssertionError("expected ValueError")
    first = {
        "generated": "2026-10-15T19:00:00Z",
        "modules": [{"module": "network", "result": {"hostname": "lab"}}],
        "findings": [{"id": "NEX-OS-DNS", "subject": "dns", "severity": "info", "title": "old"}],
    }
    second = {
        "generated": "2026-10-15T20:00:00Z",
        "modules": [{"module": "network", "result": {"hostname": "lab"}}],
        "findings": [{"id": "NEX-OS-DNS", "subject": "dns", "severity": "info", "title": "new"}],
    }
    write_case(first, str(tmp_path))
    write_case(second, str(tmp_path))
    older, newer = resolve_diff_pair([], str(tmp_path))
    assert older != newer
    assert cases_for_host(str(tmp_path), "lab")[-1]["high"] == 0
    changes = diff_findings(
        __import__("json").loads(open(older, encoding="utf-8").read())["findings"],
        __import__("json").loads(open(newer, encoding="utf-8").read())["findings"],
    )
    assert changes["changed"][0]["after"]["title"] == "new"


def test_case_directory_spills_evidence(tmp_path):
    payload = {
        "tool": "network-explorer",
        "version": "2.1.0",
        "generated": "2026-10-15T19:49:38Z",
        "modules": [
            {
                "module": "listeners",
                "result": {"host": "lab", "listeners": [], "evidence": "TCP 127.0.0.1:445 LISTENING 4\n"},
            }
        ],
        "findings": [],
        "scope": {"mode": "audit", "limitations": ["example"]},
    }
    case = write_case(payload, str(tmp_path))
    evidence = list((tmp_path / "lab").rglob("listeners.txt"))
    assert evidence and "LISTENING" in evidence[0].read_text(encoding="utf-8")
    report = list((tmp_path / "lab").rglob("report.md"))[0].read_text(encoding="utf-8")
    assert "Scope" in report
    result = json.loads(list((tmp_path / "lab").rglob("result.json"))[0].read_text(encoding="utf-8"))
    assert result["modules"][0]["result"]["evidence_file"] == "evidence/listeners.txt"
    assert "evidence" not in result["modules"][0]["result"]
    assert case
