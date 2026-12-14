import json
import sys

from console import Palette, render_select
from doctor import evaluate_doctor
from network_explorer import (
    _choose_surface,
    _interactive,
    _selected_modules,
    _watch,
    build_parser,
    main,
    module_status,
    print_summary,
    run_cases,
    run_diff,
)
from port_scanner import _progress_bar, progress_enabled, set_output_color
from run import install_plan
from scan_plan import resolve_port_scan


def test_picker_fills_the_selected_row():
    options = [("cli", "cli", ""), ("gui", "gui", "loopback console"), ("exit", "exit", "")]
    plain = render_select("Open", options, 1, Palette(False))
    rows = [line for line in plain.splitlines() if "[x]" in line or "[ ]" in line]
    assert "[x]" in rows[1] and "gui" in rows[1]
    assert "[ ]" in rows[0] and "cli" in rows[0]
    assert "[ ]" in rows[2] and "exit" in rows[2]
    colored = render_select("Open", options, 1, Palette(True))
    assert "\x1b[7m" in colored
    widths = [len(line.split("│")[0]) for line in plain.splitlines() if "│" in line]
    assert len(set(widths)) == 1


def _keys(monkeypatch, *keys):
    pending = iter(keys)
    monkeypatch.setattr("console.read_key", lambda: next(pending))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)


def test_bare_launch_asks_cli_or_gui(monkeypatch, capsys):
    _keys(monkeypatch, "down", "enter")
    args = build_parser().parse_args([])
    assert _choose_surface(args) == "gui"
    output = capsys.readouterr().out
    assert "[x]" in output
    assert "cli" in output
    assert "gui" in output
    assert "exit" in output


def test_enter_keeps_the_command_line(monkeypatch):
    _keys(monkeypatch, "enter")
    args = build_parser().parse_args([])
    assert _choose_surface(args) == "cli"


def test_exit_row_leaves_without_the_menu(monkeypatch, tmp_path):
    _keys(monkeypatch, "3")
    args = build_parser().parse_args([])
    assert _choose_surface(args) == "exit"
    monkeypatch.setattr("network_explorer._choose_surface", lambda _args: "exit")
    monkeypatch.setattr(
        "network_explorer._interactive",
        lambda *_args: (_ for _ in ()).throw(AssertionError("menu")),
    )
    assert main(["--log-dir", str(tmp_path)]) == 0


def test_a_pipe_does_not_ask(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr("console.read_key", lambda: (_ for _ in ()).throw(AssertionError("prompted")))
    args = build_parser().parse_args([])
    assert _choose_surface(args) == "cli"


def test_gui_choice_opens_the_console(monkeypatch, tmp_path):
    opened = {}

    def serve(root, port, open_browser=True, show_banner=True):
        opened["root"] = root
        opened["port"] = port
        opened["browser"] = open_browser
        opened["banner"] = show_banner
        return 0

    monkeypatch.setattr("network_explorer._choose_surface", lambda args: "gui")
    monkeypatch.setattr("ui_app.serve_ui", serve)
    assert main(["--case-dir", str(tmp_path), "--log-dir", str(tmp_path), "--no-browser"]) == 0
    assert opened["banner"] is False
    assert opened["browser"] is False
    assert opened["root"] == str(tmp_path)


def test_parser_defaults_to_safe_and_local():
    args = build_parser().parse_args([])
    assert args.profile == "safe"
    assert args.ports is None
    assert args.external is False
    assert args.discover is False


def test_plain_port_flag_is_noninteractive_top_tcp():
    args = build_parser().parse_args(["--ports", "--profile", "safe"])
    plan = resolve_port_scan(args, auto_mode=True, interactive=False)
    assert plan["scan_type"] == "top"
    assert plan["protocol"] == "tcp"
    assert plan["port_spec"] is None
    assert plan["no_banner"] is True


def test_explicit_ports_override_the_profile():
    args = build_parser().parse_args(["--ports", "22,80,443"])
    plan = resolve_port_scan(args, auto_mode=True, interactive=False)
    assert plan["scan_type"] == "range"
    assert plan["port_spec"] == "22,80,443"


def test_aggressive_profile_has_a_bounded_default_range():
    args = build_parser().parse_args(["--all", "--profile", "aggressive"])
    plan = resolve_port_scan(args, auto_mode=True, interactive=False)
    assert plan["scan_type"] == "connect"
    assert plan["port_spec"] == "1-1024"


def test_summary_accepts_a_missing_signal(capsys):
    print_summary(
        [
            {
                "module": "wifi",
                "result": {"networks": [{"ssid": "Cafe", "bssids": [], "signal": None, "channel": None}]},
            },
            {
                "module": "os",
                "result": {"data": {"firewall": "inactive", "antivirus": "not_found", "details": []}},
            },
        ],
        show_colors=False,
    )
    output = capsys.readouterr().out
    assert "Cafe" in output
    assert "INACTIVE" in output
    assert "NOT_FOUND" in output


def test_audit_selects_the_local_case_modules():
    args = build_parser().parse_args(["--audit"])
    assert _selected_modules(args) == ["os", "network", "listeners"]


def test_module_status_keeps_a_missing_radio_from_failing_the_run():
    assert module_status({"status": "unavailable", "error": "backend_unavailable"}) == "unavailable"
    assert module_status({"status": "ok_empty", "networks": []}) == "ok"
    assert module_status({"status": "error", "error": "boom", "networks": []}) == "error"
    assert module_status({"127.0.0.1": {"open_ports": {}}}) == "ok"


def test_install_plan_does_not_install_on_a_closed_stdin():
    assert install_plan([], False, False) == "ok"
    assert install_plan(["requests"], False, False) == "abort"
    assert install_plan(["requests"], False, True) == "ask"
    assert install_plan(["requests"], True, False) == "install"


def test_menu_audit_does_not_stick(monkeypatch):
    calls = {"n": 0}
    written = []

    def menu():
        calls["n"] += 1
        if calls["n"] == 1:
            return (["os", "network", "listeners"], True, "audit")
        if calls["n"] == 2:
            return (["wifi"], True, None)
        return ([], True, "exit")

    monkeypatch.setattr("network_explorer.main_menu", menu)
    monkeypatch.setattr("network_explorer._run_modules", lambda *args, **kwargs: [])
    monkeypatch.setattr("network_explorer.evaluate_doctor", lambda facts: {"checks": [], "ok": True})
    monkeypatch.setattr("network_explorer.gather_facts", lambda **kwargs: {})
    monkeypatch.setattr("network_explorer.write_case", lambda payload, root: written.append(payload.get("scope")) or "case")

    args = build_parser().parse_args(["--yes", "--silent"])
    assert _interactive(args, "") == 0
    assert len(written) == 1
    assert written[0]["mode"] == "audit"
    assert written[0]["limitations"]
    assert args.audit is False


def test_diff_command_prints_a_change(tmp_path, capsys):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(
        json.dumps({"findings": [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "medium", "title": "partial"}]}),
        encoding="utf-8",
    )
    new.write_text(
        json.dumps({"findings": [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "high", "title": "off"}]}),
        encoding="utf-8",
    )
    assert run_diff([str(old), str(new)]) == 0
    output = capsys.readouterr().out
    assert "Changed: 1" in output
    assert "medium -> high" in output


def test_cases_command_lists_a_saved_audit(tmp_path, capsys):
    from cases import write_case

    write_case(
        {
            "generated": "2026-10-15T19:00:00Z",
            "modules": [{"module": "network", "result": {"hostname": "lab"}}],
            "findings": [{"id": "NEX-OS-FW-OFF", "subject": "firewall", "severity": "high", "title": "off"}],
        },
        str(tmp_path),
    )
    assert run_cases(["--case-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "lab" in output
    assert "2026-10-15T19:00:00Z" in output


def test_diff_without_paths_uses_the_two_newest_cases(tmp_path, capsys):
    from cases import write_case

    for stamp, title in (("2026-10-15T19:00:00Z", "old"), ("2026-10-15T20:00:00Z", "new")):
        write_case(
            {
                "generated": stamp,
                "modules": [{"module": "network", "result": {"hostname": "lab"}}],
                "findings": [{"id": "NEX-OS-DNS", "subject": "dns", "severity": "info", "title": title, "detail": title}],
            },
            str(tmp_path),
        )
    assert run_diff(["--case-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "Changed: 1" in output


def test_watch_stops_after_the_requested_cycle(monkeypatch, tmp_path):
    monkeypatch.setattr("network_explorer._run_modules", lambda *args, **kwargs: [])
    monkeypatch.setattr("network_explorer.write_case", lambda payload, root: str(tmp_path / "case"))
    slept = []
    monkeypatch.setattr("network_explorer.time.sleep", lambda seconds: slept.append(seconds))
    args = build_parser().parse_args(
        ["--watch", "--yes", "--silent", "--interval", "30s", "--watch-cycles", "2", "--case-dir", str(tmp_path)]
    )
    assert _watch(args, "") == 0
    assert slept == [30.0]


def test_progress_stays_off_a_pipe_and_honors_no_color():
    assert progress_enabled(True, False) is False
    assert progress_enabled(None, True) is True
    assert progress_enabled(False, True) is False
    set_output_color(False)
    try:
        assert "\x1b" not in _progress_bar(1, 4, 0)
    finally:
        set_output_color(True)


def test_doctor_requires_a_current_python_and_treats_admin_as_a_warning():
    old = evaluate_doctor({"python": (3, 8), "modules": {"requests": True}, "platform": "Linux"})
    assert old["ok"] is False
    windows = evaluate_doctor(
        {
            "python": (3, 12, 0),
            "modules": {"requests": True},
            "platform": "Windows",
            "admin": False,
            "wlan": True,
        }
    )
    assert windows["ok"] is True
    assert any(check["status"] == "warn" and check["name"] == "Administrator" for check in windows["checks"])
    warned = evaluate_doctor(
        {
            "python": (3, 15, 0),
            "modules": {"requests": True},
            "platform": "Windows",
            "admin": True,
            "wlan": True,
            "bluetooth_backend": {"status": "warn", "detail": "Bluetooth needs a WinRT build for Python 3.15."},
        }
    )
    assert warned["ok"] is True
    assert any(check["name"] == "Bluetooth" and check["status"] == "warn" for check in warned["checks"])
