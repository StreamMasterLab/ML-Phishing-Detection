"""Local-only browser blocking validation; does not edit the real threat DB.

Run from the project root with the normal backend stopped and a separate
Chrome profile. Never use the test backend for ordinary browsing.
"""
import argparse
import json
import socket
import sys
import tempfile
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
HOST = "127.0.0.1"
API_PORT = 8000
WEB_PORT = 8080
BLOCK_PATH = "/dynamic_test.html"
STATIC_PATH = "/dnr_test.html"
CONTROL_PATH = "/control.html"
REDIRECT_PATH = "/redirect.html"
GATE_PATH = "/safe_test.html"
BASE_URL = f"http://{HOST}:{WEB_PORT}"
TEST_URL = BASE_URL + BLOCK_PATH


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address):
        self.counts = Counter()
        self.count_lock = threading.Lock()
        super().__init__(address, FixtureHandler)

    def record(self, path):
        with self.count_lock:
            self.counts[path] += 1
            return self.counts[path]

    def report(self):
        with self.count_lock:
            return {
                "control_requests": self.counts[CONTROL_PATH],
                "redirect_requests": self.counts[REDIRECT_PATH],
                "dynamic_target_requests": self.counts[BLOCK_PATH],
                "static_target_requests": self.counts[STATIC_PATH],
                "gate_test_requests": self.counts[GATE_PATH],
                "note": "Zero target requests alone is not a pass; verify the browser block page after each attempt."
            }


class FixtureHandler(BaseHTTPRequestHandler):
    def respond(self, status, body, content_type, head=False, location=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_GET(self):
        self.handle_fixture()

    def do_HEAD(self):
        self.handle_fixture(head=True)

    def handle_fixture(self, head=False):
        path = self.path
        if path == "/results":
            self.respond(200, json.dumps(self.server.report(), indent=2),
                         "application/json", head)
            return
        if path == "/favicon.ico":
            self.respond(404, "", "text/plain", head)
            return
        if path not in {CONTROL_PATH, REDIRECT_PATH, BLOCK_PATH, STATIC_PATH, GATE_PATH}:
            self.respond(404, "Unknown test path", "text/plain", head)
            return
        count = self.server.record(path)
        print(f"[DESTINATION] {self.command} {path} count={count}", flush=True)
        if path == REDIRECT_PATH:
            self.respond(302, "Redirect fixture", "text/plain", head,
                         location=BLOCK_PATH)
            return
        if path == CONTROL_PATH:
            body = """<!doctype html><meta charset="utf-8"><title>Local test control</title>
<h1>Local blocking test: control loaded</h1><p>These are harmless local fixtures.</p>
<ul><li><a href="/dynamic_test.html">Dynamic threat target (same tab)</a></li>
<li><a href="/dynamic_test.html" target="_blank" rel="noopener">Dynamic target (new tab)</a></li>
<li><a href="/redirect.html">Redirect to dynamic target</a></li>
<li><a href="/dnr_test.html">Static rule target</a></li>
<li><a href="/safe_test.html">Navigation gate test</a></li>
<li><a href="/results">Request counts</a></li></ul>"""
        elif path in {BLOCK_PATH, STATIC_PATH}:
            body = "<!doctype html><h1>BLOCK TEST FAILED: target reached</h1><p>Harmless local test content only.</p>"
        else:
            body = "<!doctype html><h1>Navigation gate destination reached</h1><p>Harmless local test content only.</p>"
        self.respond(200, body, "text/html; charset=utf-8", head)


def make_test_feed(directory):
    from src.threat_intelligence import ThreatIntelligence

    # Simulate an OpenPhish refresh in a NEW, temporary database only.
    # This is not real OpenPhish data and must never be used for browsing.
    db = ThreatIntelligence(Path(directory) / "fixture.db")
    db.replace_source([TEST_URL], "OpenPhish")
    if not db.check_fresh_url(TEST_URL)["fresh_threat_match"]:
        raise RuntimeError("Test feed did not become fresh")
    if db.get_threat_rule_snapshot()["urls"] != [TEST_URL]:
        raise RuntimeError("Unexpected test feed snapshot")
    if db.check_fresh_url(BASE_URL + CONTROL_PATH)["known_threat"]:
        raise RuntimeError("Control unexpectedly matches test feed")
    return db


def self_test():
    """Test counter logic and isolated database; no Chrome or ML required."""
    with tempfile.TemporaryDirectory(prefix="phishing-fixture-check-") as directory:
        make_test_feed(directory)
    with FixtureServer((HOST, 0)) as web:
        thread = threading.Thread(target=web.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://{HOST}:{web.server_port}"
            opener = build_opener(ProxyHandler({}))
            def get(path):
                with opener.open(base + path, timeout=5) as response:
                    return response.read()
            assert json.loads(get("/results"))["dynamic_target_requests"] == 0
            assert b"control loaded" in get(CONTROL_PATH)
            assert b"BLOCK TEST FAILED" in get(REDIRECT_PATH)
            assert b"BLOCK TEST FAILED" in get(STATIC_PATH)
            assert b"destination reached" in get(GATE_PATH)
            report = json.loads(get("/results"))
            for key in ("control_requests", "redirect_requests", "dynamic_target_requests",
                        "static_target_requests", "gate_test_requests"):
                assert report[key] == 1, (key, report)
            print("SELF-TEST PASSED: isolated feed and destination counters")
        finally:
            web.shutdown()
            thread.join()


def run():
    import uvicorn
    from backend import main as backend_main

    # Reserve the API port before creating the temporary feed or serving pages.
    # An existing backend must be stopped; do not silently switch ports.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as api_socket:
        api_socket.bind((HOST, API_PORT))
        with FixtureServer((HOST, WEB_PORT)) as web:
            with tempfile.TemporaryDirectory(prefix="phishing-block-validation-") as directory:
                db = make_test_feed(directory)
                original_factory = backend_main.HybridDecisionEngine

                def test_engine_factory(**kwargs):
                    return original_factory(threat_engine=db, **kwargs)

                # Override only this process's engine factory. No source files
                # or real DB records are changed. All production routes remain.
                backend_main.HybridDecisionEngine = test_engine_factory
                thread = threading.Thread(target=web.serve_forever, daemon=True)
                thread.start()
                try:
                    print("\nTEST MODE ONLY — simulated feed, do not browse normally", flush=True)
                    print("Test DB:", db.db_path, flush=True)
                    print("API:", f"http://{HOST}:{API_PORT}/health", flush=True)
                    print("Control:", BASE_URL + CONTROL_PATH, flush=True)
                    print("Exact test threat:", TEST_URL, flush=True)
                    print("Results:", BASE_URL + "/results", flush=True)
                    config = uvicorn.Config(backend_main.app, host=HOST, port=API_PORT,
                                            workers=1, reload=False)
                    uvicorn.Server(config).run(sockets=[api_socket])
                finally:
                    backend_main.HybridDecisionEngine = original_factory
                    web.shutdown()
                    thread.join()
                    print("FINAL COUNTS:", json.dumps(web.report(), indent=2), flush=True)
                    print("Test backend stopped. Temporary database will be removed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        try:
            run()
        except KeyboardInterrupt:
            pass
