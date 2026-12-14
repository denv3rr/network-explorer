import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import ui_app
from cases import write_case
from ui_app import (
    bind_loopback,
    build_overview,
    make_handler,
    page_id_from_body,
    page_left,
    reset_presence,
    resolve_case_file,
    watch_until_page_leaves,
)


def _case(stamp, title):
    return {
        "generated": stamp,
        "modules": [
            {"module": "network", "result": {"hostname": "lab"}},
            {
                "module": "listeners",
                "result": {
                    "host": "lab",
                    "listeners": [
                        {
                            "protocol": "tcp",
                            "address": "0.0.0.0",
                            "port": 445,
                            "process": "System",
                            "exposure": "all",
                            "reachability": {"state": "no-allow-rule", "detail": "No inbound allow rule names this port."},
                        }
                    ],
                },
            },
        ],
        "findings": [{"id": "NEX-LISTEN-445", "subject": "lab", "severity": "medium", "title": title, "detail": title}],
    }


def test_overview_matches_the_two_newest_cases(tmp_path):
    write_case(_case("2026-10-15T19:00:00Z", "old"), str(tmp_path))
    write_case(_case("2026-10-15T20:00:00Z", "new"), str(tmp_path))
    overview = build_overview(str(tmp_path))
    assert overview["hosts"][0]["host"] == "lab"
    match = overview["hosts"][0]["match"]
    assert match["empty"] is False
    assert match["changed"][0]["after"]["title"] == "new"


def test_case_paths_cannot_leave_the_case_directory(tmp_path):
    written = write_case(_case("2026-10-15T19:00:00Z", "only"), str(tmp_path))
    inside = str(__import__("pathlib").Path(written) / "result.json")
    assert resolve_case_file(str(tmp_path), inside).name == "result.json"
    try:
        resolve_case_file(str(tmp_path), str(tmp_path.parent / "result.json"))
    except ValueError as exc:
        assert "outside" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_console_serves_the_page_and_the_overview(tmp_path):
    write_case(_case("2026-10-15T19:00:00Z", "only"), str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as response:
            page = response.read().decode("utf-8")
        assert response.status == 200
        assert "NEX" in page
        assert "Case match" in page
        assert "textContent" in page
        assert "pagehide" in page
        assert "/api/bye" in page
        assert "nexPage" in page
        assert "after.action" in page
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview") as response:
            overview = json.load(response)
        assert overview["hosts"][0]["cases"][0]["findings"] == 1
        escaped = urllib.parse.quote(str(tmp_path.parent / "result.json"))
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/case?path={escaped}")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("expected 404")
    finally:
        server.shutdown()
        server.server_close()


def test_bind_uses_the_real_port_and_refuses_one_past_the_end(tmp_path):
    server = bind_loopback(make_handler(str(tmp_path)), 0)
    try:
        assert server is not None
        assert server.server_address[1] != 0
    finally:
        if server is not None:
            server.server_close()
    assert bind_loopback(make_handler(str(tmp_path)), 65536) is None


def test_page_left_waits_for_every_tab_and_ignores_a_glance_away():
    assert page_left(100, False, {"a": {"last": 1, "bye": 1}}) is False
    assert page_left(100, True, {}) is False
    one = {"a": {"last": 10.0, "bye": 10.0}}
    assert page_left(11.0, True, one, bye_grace=1.5, quiet=6) is False
    assert page_left(12.0, True, one, bye_grace=1.5, quiet=6) is True
    refreshed = {"a": {"last": 12.5, "bye": 0.0}}
    assert page_left(13.0, True, refreshed, bye_grace=1.5, quiet=6) is False
    pages = {
        "a": {"last": 10.0, "bye": 10.1},
        "b": {"last": 10.0, "bye": 0.0},
    }
    assert page_left(13.0, True, pages, bye_grace=1.5, quiet=6) is False
    pages["b"] = {"last": 10.0, "bye": 10.2}
    assert page_left(13.0, True, pages, bye_grace=1.5, quiet=6) is True
    quiet = {"a": {"last": 10.0, "bye": 0.0}}
    assert page_left(15.9, True, quiet, bye_grace=1.5, quiet=6) is False
    assert page_left(16.0, True, quiet, bye_grace=1.5, quiet=6) is True
    # A fresh close notice keeps the reload window even when the last ping is old.
    held = {"a": {"last": 10.0, "bye": 19.0}}
    assert page_left(20.0, True, held, bye_grace=1.5, quiet=6) is False
    # The default silence window is minutes, so a background tab is not a close.
    assert page_left(40.0, True, {"a": {"last": 10.0, "bye": 0.0}}) is False


def test_page_ids_are_short_tokens():
    assert page_id_from_body(b"") == "page"
    assert page_id_from_body(b'{"id": "tab-a"}') == "tab-a"
    assert page_id_from_body(b'{"id": "../etc"}') == "etc"
    assert page_id_from_body(b"not-json") == "not-json"
    assert len(page_id_from_body(b'{"id": "' + b"a" * 80 + b'"}')) == 64


def _post(url: str, payload: dict) -> int:
    data = json.dumps(payload).encode("utf-8")
    last = None
    for _ in range(30):
        request = urllib.request.Request(url, data=data, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=2) as response:
                response.read()
                return response.status
        except urllib.error.URLError as exc:
            last = exc
            time.sleep(0.05)
    raise AssertionError(last)


def test_closing_every_page_stops_the_server(tmp_path, monkeypatch):
    monkeypatch.setattr(ui_app, "BYE_GRACE", 0.25)
    reset_presence()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stop = threading.Event()
    watcher = threading.Thread(
        target=watch_until_page_leaves,
        args=(server, stop),
        kwargs={"interval": 0.05},
        daemon=True,
    )
    watcher.start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        time.sleep(0.2)
        assert thread.is_alive()
        assert _post(base + "/api/ping", {"id": "tab-a"}) == 204
        assert _post(base + "/api/ping", {"id": "tab-b"}) == 204
        assert _post(base + "/api/bye", {"id": "tab-a"}) == 204
        time.sleep(0.6)
        assert thread.is_alive()
        assert _post(base + "/api/ping", {"id": "tab-a"}) == 204
        time.sleep(0.6)
        assert thread.is_alive()
        assert _post(base + "/api/bye", {"id": "tab-a"}) == 204
        assert _post(base + "/api/bye", {"id": "tab-b"}) == 204
        thread.join(2)
        assert not thread.is_alive()
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        reset_presence()
