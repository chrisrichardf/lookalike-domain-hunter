"""Exercise the real HTTP code against a local server (no internet needed)."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from hunter.checks import fetch

PHISH = b"""<!doctype html><html><head><title> Paytm &amp; KYC   Update </title></head>
<body><h1>Complete your Paytm KYC</h1><form><input name=mobile><input type="password" name=mpin></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = PHISH if self.path == "/" else b"nope"
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_fetch_detects_login_page(server):
    r = fetch(server, "paytm", timeout=3)
    assert r.status == 200
    assert r.title == "Paytm & KYC Update"
    assert r.has_login_form and r.mentions_brand
    assert r.final_url.startswith("http://")


def test_fetch_unreachable():
    r = fetch("127.0.0.1:9", "paytm", timeout=1)  # discard port: nothing listens
    assert r.status is None and r.error
