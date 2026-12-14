import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from cases import write_case
from ui_app import build_overview, make_handler, resolve_case_file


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
