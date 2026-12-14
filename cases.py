"""Case files, finding suppressions, and report diffs."""

import json
import re
import socket
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from netutil import json_safe
from report import render_markdown


def _safe_component(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value or "").strip("-")
    return (cleaned or "host")[:48]


def _hostname(payload: dict) -> str:
    for entry in payload.get("modules") or []:
        result = entry.get("result") if isinstance(entry, dict) else None
        if not isinstance(result, dict):
            continue
        if result.get("hostname"):
            return str(result["hostname"])
        if result.get("host"):
            return str(result["host"])
    return "host"


def _extract_evidence(payload: dict, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for entry in payload.get("modules") or []:
        if not isinstance(entry, dict):
            continue
        result = entry.get("result")
        if not isinstance(result, dict):
            continue
        _spill(result, directory, f"{entry.get('module') or 'module'}.txt")
        data = result.get("data")
        baseline = data.get("baseline") if isinstance(data, dict) else None
        if isinstance(baseline, dict):
            _spill(baseline, directory, "baseline.txt")


def _spill(record: dict, directory: Path, name: str) -> None:
    text = record.get("evidence")
    if not isinstance(text, str) or not text.strip():
        return
    path = directory / name
    path.write_text(text, encoding="utf-8")
    record["evidence_file"] = f"evidence/{name}"
    record["evidence_bytes"] = len(text.encode("utf-8"))
    del record["evidence"]


def write_case(payload: dict, root: str) -> str:
    """Write ``result.json``, ``report.md``, and raw command output under ``root``."""
    stamp = str(payload.get("generated") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    folder = _safe_component(stamp.replace(":", "").replace("-", ""))
    path = Path(root) / _safe_component(_hostname(payload)) / folder
    path.mkdir(parents=True, exist_ok=True)
    export = json_safe(payload)
    if not isinstance(export, dict):
        export = {}
    _extract_evidence(export, path / "evidence")
    (path / "result.json").write_text(json.dumps(export, indent=2) + "\n", encoding="utf-8")
    (path / "report.md").write_text(render_markdown(export), encoding="utf-8")
    return str(path)


def load_suppressions(path: str) -> list:
    """Load ``{"suppress": [{"id", "subject", "reason", "until"}]}``."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rules = data.get("suppress") if isinstance(data, dict) else None
    if not isinstance(rules, list):
        raise ValueError("suppressions file needs a suppress list")
    cleaned = []
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("id"):
            raise ValueError("each suppression needs an id")
        until = str(rule.get("until") or "")
        if until:
            try:
                datetime.strptime(until, "%Y-%m-%d")
            except ValueError as exc:
                raise ValueError(
                    f"suppression until must be YYYY-MM-DD ({rule['id']}): {until}"
                ) from exc
        cleaned.append(
            {
                "id": str(rule["id"]),
                "subject": str(rule.get("subject") or ""),
                "reason": str(rule.get("reason") or ""),
                "until": until,
            }
        )
    return cleaned


def _rule_active(rule: dict, today: date) -> bool:
    until = rule.get("until") or ""
    if not until:
        return True
    try:
        expiry = datetime.strptime(until, "%Y-%m-%d").date()
    except ValueError:
        return False
    return expiry >= today


def _matches(rule: dict, finding: dict) -> bool:
    if rule.get("id") != finding.get("id"):
        return False
    subject = rule.get("subject") or ""
    if subject and subject != str(finding.get("subject") or ""):
        return False
    return True


def apply_suppressions(findings: list, rules: list, today: Optional[date] = None) -> list:
    """Mark matching findings suppressed. Expired rules are left unused."""
    current = today or date.today()
    active = [rule for rule in rules or [] if _rule_active(rule, current)]
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        for rule in active:
            if _matches(rule, finding):
                finding["suppressed"] = True
                if rule.get("reason"):
                    finding["suppression_reason"] = rule["reason"]
                break
    return findings


def list_cases(root: str) -> list:
    """Return saved audits under ``root/<host>/<stamp>/result.json``, oldest first."""
    base = Path(root)
    if not base.is_dir():
        return []
    rows = []
    for result in base.glob("*/*/result.json"):
        try:
            payload = json.loads(result.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        findings = payload.get("findings") if isinstance(payload.get("findings"), list) else []
        high = sum(
            1
            for item in findings
            if isinstance(item, dict) and item.get("severity") == "high" and not item.get("suppressed")
        )
        attention = sum(
            1
            for item in findings
            if isinstance(item, dict)
            and item.get("severity") in {"high", "medium"}
            and not item.get("suppressed")
        )
        rows.append(
            {
                "host": result.parent.parent.name,
                "stamp": result.parent.name,
                "generated": str(payload.get("generated") or result.parent.name),
                "result": str(result),
                "directory": str(result.parent),
                "findings": len([item for item in findings if isinstance(item, dict)]),
                "high": high,
                "attention": attention,
            }
        )
    rows.sort(key=lambda item: (_case_order(item), item["stamp"]))
    return rows


def _case_order(row: dict) -> str:
    """One timestamp shape so an ISO time and a compact folder name compare.

    ``2026-12-01T00:00:00Z`` sorts before ``20260101T000000Z`` as raw text,
    which would call December older than January.
    """
    text = str(row.get("generated") or row.get("stamp") or "")
    return text.replace("-", "").replace(":", "")


def _same_path(left: Path, right: Path) -> bool:
    try:
        return left.resolve() == right.resolve()
    except OSError:
        return str(left) == str(right)


def cases_for_host(root: str, host: str) -> list:
    wanted = _safe_component(host).lower()
    return [row for row in list_cases(root) if str(row["host"]).lower() == wanted]


def preferred_host(root: str) -> str:
    rows = list_cases(root)
    if not rows:
        return _safe_component(socket.gethostname())
    wanted = _safe_component(socket.gethostname()).lower()
    if any(str(row["host"]).lower() == wanted for row in rows):
        return next(row["host"] for row in rows if str(row["host"]).lower() == wanted)
    return rows[-1]["host"]


def previous_result(root: str, result_path: str) -> Optional[str]:
    """Return the case file that precedes ``result_path`` for the same host."""
    current = Path(result_path)
    host = current.parent.parent.name
    rows = cases_for_host(root, host)
    paths = [row["result"] for row in rows]
    for index, path in enumerate(paths):
        if _same_path(Path(path), current) and index > 0:
            return paths[index - 1]
    return None


def resolve_diff_pair(paths: list, root: str) -> tuple:
    """Pick the two result files a diff should compare.

    Two paths are used as given. One path is compared with the previous case
    for that host. No paths compares the two newest cases for this computer.
    """
    if len(paths) > 2:
        raise ValueError("usage: nex diff [OLD.json] [NEW.json]")
    if len(paths) == 2:
        return str(paths[0]), str(paths[1])
    if len(paths) == 1:
        newer = str(Path(paths[0]))
        older = previous_result(root, newer)
        if not older:
            raise ValueError("No earlier case to compare with that file.")
        return older, newer
    host = preferred_host(root)
    rows = cases_for_host(root, host)
    if len(rows) < 2:
        raise ValueError("Need two cases for this host. Run nex audit --yes again.")
    return rows[-2]["result"], rows[-1]["result"]


def load_findings(path: str) -> list:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = payload.get("findings") if isinstance(payload, dict) else None
    return findings if isinstance(findings, list) else []


def parse_interval(text: str) -> float:
    """Parse ``30s``, ``15m``, or ``1h`` into seconds. The floor is 30 seconds."""
    raw = (text or "").strip().lower()
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([smh])?", raw)
    if not match:
        raise ValueError("Interval must look like 30s, 15m, or 1h.")
    number = float(match.group(1))
    unit = match.group(2) or "s"
    seconds = number * {"s": 1, "m": 60, "h": 3600}[unit]
    if seconds < 30:
        raise ValueError("Watch interval must be at least 30 seconds.")
    return seconds


def finding_key(finding: dict) -> tuple:
    ident = finding.get("id") or finding.get("title") or ""
    return (str(ident), str(finding.get("subject") or ""))


def _comparison_fields(finding: dict) -> tuple:
    """Fields that make two observations of the same subject a real change.

    Evidence and the plain-language action are left out. A process id, or
    rewritten advice, can change without the finding changing.
    """
    return (
        str(finding.get("severity") or ""),
        str(finding.get("title") or ""),
        str(finding.get("detail") or ""),
        bool(finding.get("suppressed")),
    )


def diff_findings(old: list, new: list) -> dict:
    """Compare two finding lists by id and subject.

    A pair that still matches, but whose severity, title, detail, or
    suppression changed, is reported in ``changed`` rather than ``unchanged``.
    """
    old_map = {finding_key(item): item for item in old or [] if isinstance(item, dict)}
    new_map = {finding_key(item): item for item in new or [] if isinstance(item, dict)}
    changed = []
    unchanged = []
    for key, item in new_map.items():
        if key not in old_map:
            continue
        if _comparison_fields(old_map[key]) != _comparison_fields(item):
            changed.append({"before": old_map[key], "after": item})
        else:
            unchanged.append(item)
    return {
        "added": [item for key, item in new_map.items() if key not in old_map],
        "resolved": [item for key, item in old_map.items() if key not in new_map],
        "changed": changed,
        "unchanged": unchanged,
    }
