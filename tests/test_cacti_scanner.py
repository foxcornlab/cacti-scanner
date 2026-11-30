#!/usr/bin/env python3
"""Tests for cacti_scanner.py.

Covers version parsing and grading (including the 1.2.31 confirmed
band, the guest-off downgrade, the <=1.2.30 CVE-2026-39893 band and
the bare-version trap), live probing against a mock Cacti server
(guest on, guest off, patched 1.2.32, version hidden, no Cacti),
local install inspection, access-log chain hunting (plain and
gzipped), inventory mode and CLI exit codes.
"""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cacti_scanner as scanner


# ---------------------------------------------------------------------------
# Version parsing and grading
# ---------------------------------------------------------------------------

class TestVersionParsing(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(scanner.parse_version("1.2.31"), ((1, 2, 31), False))

    def test_bare(self):
        self.assertEqual(scanner.parse_version("1.2"), (None, True))

    def test_garbage(self):
        self.assertEqual(scanner.parse_version("garbage"), (None, False))

    def test_none(self):
        self.assertEqual(scanner.parse_version(None), (None, False))

    def test_whitespace(self):
        self.assertEqual(scanner.parse_version("  1.2.32\n"), ((1, 2, 32), False))

    def test_version_in_text(self):
        self.assertEqual(scanner.parse_version("Version 1.2.31"),
                         ((1, 2, 31), False))


class TestGrading(unittest.TestCase):
    def test_1_2_31_is_vulnerable(self):
        version, _ = scanner.parse_version("1.2.31")
        verdict, detail = scanner.grade_version(version)
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("4HTTP2ROOT", detail)
        self.assertIn("9013", detail)

    def test_1_2_31_guest_off_is_not_exposed(self):
        version, _ = scanner.parse_version("1.2.31")
        verdict, detail = scanner.grade_version(version, guest_off=True)
        self.assertEqual(verdict, "NOT-EXPOSED")
        self.assertIn("mitigation, not a fix", detail)
        self.assertIn("GHSA-5x85-g4vc-gq53", detail)

    def test_guest_off_does_not_change_patched(self):
        version, _ = scanner.parse_version("1.2.32")
        verdict, _ = scanner.grade_version(version, guest_off=True)
        self.assertEqual(verdict, "PATCHED")

    def test_patched_band(self):
        for raw in ("1.2.32", "1.2.33", "1.3.0"):
            version, _ = scanner.parse_version(raw)
            verdict, _ = scanner.grade_version(version)
            self.assertEqual(verdict, "PATCHED", raw)

    def test_old_versions_vulnerable_on_cve_2026_39893(self):
        # 1.2.30 and earlier carry the separate rfilter pre-auth SQLi,
        # fixed in 1.2.31. 4HTTP2ROOT is unconfirmed there, never clean.
        for raw in ("1.2.30", "1.2.29", "1.2.0"):
            version, _ = scanner.parse_version(raw)
            verdict, detail = scanner.grade_version(version)
            self.assertEqual(verdict, "VULNERABLE", raw)
            self.assertIn("CVE-2026-39893", detail)
            self.assertIn("unconfirmed", detail)

    def test_none_is_unknown(self):
        verdict, _ = scanner.grade_version(None)
        self.assertEqual(verdict, "UNKNOWN")


# ---------------------------------------------------------------------------
# Mock Cacti server
# ---------------------------------------------------------------------------

def _login_page(version):
    footer = ("<div class='versionInfo'>Version %s | 2004-2026</div>"
              % version) if version else ""
    return ("<html><head><title>Cacti</title></head><body>"
            "<form action='auth_login.php' method='post'>"
            "<input name='login_username'>"
            "</form>%s</body></html>" % footer).encode()


def _graph_page():
    return ("<html><head><title>Cacti - Graphs</title></head><body>"
            "<div class='cactiTreeNavigationArea'>tree</div>"
            "<a href='graph_view.php?action=preview'>Preview</a>"
            "</body></html>").encode()


def _realtime_page():
    return ("<html><head><title>Cacti - Realtime</title></head><body>"
            "<div id='graph_realtime'>Realtime Graphs</div>"
            "</body></html>").encode()


class MockCactiHandler(BaseHTTPRequestHandler):
    # Set on the server object: version, guest_on
    def log_message(self, *args):
        pass

    def do_GET(self):
        version = self.server.version
        guest_on = self.server.guest_on
        if self.path == "/auth_login.php":
            body = _login_page(version)
            self._send(200, body)
        elif self.path == "/graph_view.php":
            if guest_on:
                self._send(200, _graph_page())
            else:
                self.send_response(302)
                self.send_header("Location", "/auth_login.php")
                self.end_headers()
        elif self.path == "/graph_realtime.php":
            if guest_on:
                self._send(200, _realtime_page())
            else:
                self.send_response(302)
                self.send_header("Location", "/auth_login.php")
                self.end_headers()
        else:
            self._send(404, b"not found")

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MockPlainHandler(BaseHTTPRequestHandler):
    # Not Cacti at all.
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>hello, not cacti</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_server(handler_cls, version=None, guest_on=True):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.version = version
    server.guest_on = guest_on
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestLiveProbe(unittest.TestCase):
    def test_1_2_31_guest_on_is_vulnerable(self):
        server, base = _start_server(MockCactiHandler, "1.2.31", True)
        try:
            verdict, detail, version, notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "VULNERABLE")
        self.assertEqual(version, (1, 2, 31))
        self.assertTrue(any("guest account is enabled" in n for n in notes))
        self.assertTrue(any("guest-reachable" in n for n in notes))

    def test_1_2_31_guest_off_is_not_exposed(self):
        server, base = _start_server(MockCactiHandler, "1.2.31", False)
        try:
            verdict, detail, version, notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "NOT-EXPOSED")
        self.assertEqual(version, (1, 2, 31))
        self.assertTrue(any("guest account is off" in n for n in notes))

    def test_1_2_32_guest_on_is_patched(self):
        server, base = _start_server(MockCactiHandler, "1.2.32", True)
        try:
            verdict, _detail, version, _notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "PATCHED")
        self.assertEqual(version, (1, 2, 32))

    def test_1_2_30_guest_on_is_vulnerable_on_old_cve(self):
        server, base = _start_server(MockCactiHandler, "1.2.30", True)
        try:
            verdict, detail, version, _notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "VULNERABLE")
        self.assertIn("CVE-2026-39893", detail)

    def test_version_hidden_is_unknown(self):
        server, base = _start_server(MockCactiHandler, None, True)
        try:
            verdict, detail, version, _notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIsNone(version)
        self.assertIn("not disclosed", detail)

    def test_not_cacti_is_not_exposed(self):
        server, base = _start_server(MockPlainHandler)
        try:
            verdict, detail, version, _notes = scanner.probe_url(base)
        finally:
            server.shutdown()
        self.assertEqual(verdict, "NOT-EXPOSED")
        self.assertIsNone(version)

    def test_unreachable_is_unknown(self):
        verdict, _detail, version, _notes = scanner.probe_url(
            "http://127.0.0.1:1")
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIsNone(version)


# ---------------------------------------------------------------------------
# Local install inspection
# ---------------------------------------------------------------------------

class TestLocalDir(unittest.TestCase):
    def _make_install(self, version):
        tmp = tempfile.mkdtemp()
        include = Path(tmp) / "include"
        include.mkdir()
        (include / "cacti_version").write_text(version + "\n")
        return tmp

    def test_version_from_cacti_version_file(self):
        root = self._make_install("1.2.31")
        version, notes = scanner.find_local_version(root)
        self.assertEqual(version, (1, 2, 31))
        self.assertTrue(any("cacti_version" in n for n in notes))

    def test_missing_version_file_is_none(self):
        tmp = tempfile.mkdtemp()
        version, notes = scanner.find_local_version(tmp)
        self.assertIsNone(version)
        self.assertTrue(any("no Cacti version found" in n for n in notes))

    def test_local_dir_grades_and_lists_db_checks(self):
        root = self._make_install("1.2.31")
        version, notes = scanner.read_local_dir(root)
        self.assertEqual(version, (1, 2, 31))
        joined = " ".join(notes)
        self.assertIn("preview_graphs_per_page", joined)
        self.assertIn("poller_item", joined)
        self.assertIn("guest_user", joined)


# ---------------------------------------------------------------------------
# Access-log hunting
# ---------------------------------------------------------------------------

LOG_LINES = [
    '203.0.113.7 - - [27/Nov/2026:10:00:00 +0000] "POST /cacti/auth_profile.php?action=update_data HTTP/1.1" 200 1234',
    '203.0.113.7 - - [27/Nov/2026:10:01:00 +0000] "GET /cacti/graph_view.php?action=preview&clear=1 HTTP/1.1" 200 5678',
    '203.0.113.7 - - [27/Nov/2026:10:02:00 +0000] "GET /cacti/graph_realtime.php?action=init&local_graph_id=1&ds_step=10&size=90 HTTP/1.1" 200 42',
    '198.51.100.9 - - [27/Nov/2026:11:00:00 +0000] "GET /cacti/graph_view.php?action=preview HTTP/1.1" 200 5678',
    '192.0.2.5 - - [27/Nov/2026:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 99',
]


class TestAccessLog(unittest.TestCase):
    def _write_log(self, lines, gz=False):
        fd, path = tempfile.mkstemp(suffix=".log.gz" if gz else ".log")
        os.close(fd)
        if gz:
            with gzip.open(path, "wt") as handle:
                handle.write("\n".join(lines) + "\n")
        else:
            Path(path).write_text("\n".join(lines) + "\n")
        return path

    def test_full_chain_one_ip_within_ten_minutes(self):
        path = self._write_log(LOG_LINES)
        hits, chains, notes = scanner.scan_access_log(path)
        self.assertEqual(len(hits), 4)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["ip"], "203.0.113.7")
        self.assertIn("all three chain stages within ten minutes", chains[0]["reason"])

    def test_single_stage_is_not_a_chain(self):
        path = self._write_log(LOG_LINES[3:])
        hits, chains, _notes = scanner.scan_access_log(path)
        self.assertEqual(len(hits), 1)
        self.assertEqual(chains, [])

    def test_gzipped_log(self):
        path = self._write_log(LOG_LINES, gz=True)
        hits, chains, _notes = scanner.scan_access_log(path)
        self.assertEqual(len(hits), 4)
        self.assertEqual(len(chains), 1)

    def test_missing_log(self):
        hits, chains, notes = scanner.scan_access_log("/nonexistent/access.log")
        self.assertEqual(hits, [])
        self.assertEqual(chains, [])
        self.assertTrue(any("does not exist" in n for n in notes))

    def test_stages_spread_over_hours_are_not_a_chain(self):
        lines = [
            '203.0.113.7 - - [27/Nov/2026:10:00:00 +0000] "POST /cacti/auth_profile.php?action=update_data HTTP/1.1" 200 1',
            '203.0.113.7 - - [27/Nov/2026:12:00:00 +0000] "GET /cacti/graph_view.php?action=preview HTTP/1.1" 200 1',
            '203.0.113.7 - - [27/Nov/2026:14:00:00 +0000] "GET /cacti/graph_realtime.php?action=init HTTP/1.1" 200 1',
        ]
        path = self._write_log(lines)
        _hits, chains, _notes = scanner.scan_access_log(path)
        self.assertEqual(chains, [])


# ---------------------------------------------------------------------------
# Inventory mode and CLI
# ---------------------------------------------------------------------------

class TestInventoryAndCLI(unittest.TestCase):
    def test_inventory_mixed_verdicts(self):
        entries = [
            {"host": "cacti-prod", "version": "1.2.31"},
            {"host": "cacti-new", "version": "1.2.32"},
            {"host": "cacti-old", "version": "1.2.30"},
            {"host": "cacti-bare", "version": "1.2"},
        ]
        results = [scanner.grade_one(e) for e in entries]
        self.assertEqual([r["verdict"] for r in results],
                         ["VULNERABLE", "PATCHED", "VULNERABLE", "UNKNOWN"])

    def test_inventory_chain_overrides_patched(self):
        path = tempfile.mktemp(suffix=".log")
        Path(path).write_text("\n".join([
            '203.0.113.7 - - [27/Nov/2026:10:00:00 +0000] "POST /cacti/auth_profile.php?action=update_data HTTP/1.1" 200 1',
            '203.0.113.7 - - [27/Nov/2026:10:01:00 +0000] "GET /cacti/graph_view.php?action=preview HTTP/1.1" 200 1',
            '203.0.113.7 - - [27/Nov/2026:10:02:00 +0000] "GET /cacti/graph_realtime.php?action=init HTTP/1.1" 200 1',
        ]) + "\n")
        result = scanner.grade_one({"host": "cacti-new", "version": "1.2.32",
                                    "access_log": path})
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertTrue(any(f["kind"] == "CHAIN-FOOTPRINT"
                            for f in result["findings"]))

    def test_cli_exit_codes(self):
        self.assertEqual(scanner.main(["--version", "1.2.32"]), 0)
        self.assertEqual(scanner.main(["--version", "1.2.31"]), 1)
        self.assertEqual(scanner.main(["--version", "1.2"]), 2)
        self.assertEqual(scanner.main([]), 3)

    def test_cli_list(self):
        self.assertEqual(scanner.main(["--list"]), 0)

    def test_cli_json(self):
        self.assertEqual(scanner.main(["--version", "1.2.31", "--json"]), 1)


if __name__ == "__main__":
    unittest.main()
