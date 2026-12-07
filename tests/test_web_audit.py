import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from web_audit.cli import main
from web_audit.models import grade_from_score
from web_audit.scanner import run_audit


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        if self.path.startswith("/weak"):
            self.send_response(200)
            self.send_header("Allow", "GET, POST, OPTIONS, TRACE")
            self.end_headers()
        else:
            self.send_response(204)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.end_headers()

    def do_GET(self):
        if self.path == "/.well-known/security.txt":
            self.send_response(404)
            self.end_headers()
            return
        if self.path == "/robots.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin\n")
            return

        if self.path.startswith("/weak"):
            self.send_response(200)
            self.send_header("Server", "nginx/1.18.0")
            self.send_header("X-Powered-By", "Express/4.17.1")
            self.send_header("Set-Cookie", "session_id=abc123; Path=/")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"<html><head><meta name='generator' content='DemoCMS 2.3'></head><body>Lab</body></html>")
            return

        # /hardened
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), camera=()")
        self.send_header("Set-Cookie", "session_id=xyz; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><body>Hardened</body></html>")


@pytest.fixture(scope="module")
def lab_server():
    server = HTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.mark.parametrize("score,grade", [(100, "A+"), (90, "A"), (75, "B"), (60, "C"), (45, "D"), (10, "F")])
def test_grade_from_score(score, grade):
    assert grade_from_score(score) == grade


def test_weak_target_detects_all_categories(lab_server):
    res = run_audit(f"{lab_server}/weak", timeout=5)
    ids = {f.id for f in res.findings}
    assert "TLS-NONE" in ids
    assert "HDR-CSP" in ids
    assert "HDR-XCTO" in ids
    assert "HDR-XFO" in ids
    assert "INFO-BANNER" in ids
    assert "CK-01" in ids
    assert "CORS-01" in ids
    assert "HTTP-TRACE" in ids
    assert "SURF-SECTXT" in ids
    assert "/robots.txt" in res.surface
    assert res.score < 60
    assert res.grade in ("D", "F")


def test_hardened_target_scores_much_higher(lab_server):
    res = run_audit(f"{lab_server}/hardened", timeout=5, check_surface=False)
    ids = {f.id for f in res.findings}
    assert "HDR-CSP" not in ids
    assert "HDR-XCTO" not in ids
    assert "HDR-XFO" not in ids  # frame-ancestors in CSP satisfies clickjacking protection
    assert "CK-01" not in ids
    assert "CORS-01" not in ids
    assert "HTTP-TRACE" not in ids
    assert res.score >= 85  # only HTTP (TLS-NONE) on local test server


def test_cli_exports_json_and_pentest_reporter_yaml(lab_server, tmp_path):
    json_out = tmp_path / "audit.json"
    yaml_out = tmp_path / "findings.yaml"
    code = main([
        f"{lab_server}/weak",
        "--json", str(json_out),
        "--export-yaml", str(yaml_out),
        "--client", "ACME Lab",
        "--fail-on", "alta",
        "-q",
    ])
    assert code == 2
    jdata = json.loads(json_out.read_text(encoding="utf-8"))
    assert jdata["status_code"] == 200
    assert jdata["grade"] in ("D", "F")

    ydata = yaml.safe_load(yaml_out.read_text(encoding="utf-8"))
    assert ydata["report"]["client"] == "ACME Lab"
    assert len(ydata["findings"]) >= 5
    assert all("title" in f and "cvss" in f and "severity" in f for f in ydata["findings"])
