from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from minisoc.incidents import build_incidents, render_incidents
from minisoc.models import SecurityEvent
from minisoc.pipeline import DEFAULT_RULES, detect_alerts, load_rules
from minisoc.web import create_server


class TestWebAndCorrelation(unittest.TestCase):
    def test_stdin_cli_and_activity_chart_html(self):
        root = Path(__file__).resolve().parents[1]
        sample = (root / "demo" / "auth.log.sample").read_text(encoding="utf-8")
        with TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "stdin-report.html"
            result = subprocess.run(
                [sys.executable, "-m", "minisoc", "-", "--year", "2026", "--html", str(html_path)],
                input=sample,
                cwd=root,
                env={**os.environ, "PYTHONPATH": "src"},
                check=True,
                capture_output=True,
                text=True,
            )
            output = json.loads(result.stdout)
            self.assertEqual(output["parsed"], 25)
            self.assertEqual(output["ignored"], 0)
            self.assertEqual(len(output["alerts"]), 4)
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Login Activity Over Time", html)
            self.assertIn("58.5 / 100 · medium", html)

    def test_source_or_account_correlation_merges_distributed_target_alerts(self):
        start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        events = []
        for idx in range(10):
            events.append(SecurityEvent(
                start + timedelta(seconds=idx), "192.0.2.10", 41000, "admin", None, "ssh_login", "failure", "srv1"
            ))
        # Second IP succeeds as admin (R5 after prior success, or another R1 burst from 192.0.2.20)
        for idx in range(10):
            events.append(SecurityEvent(
                start + timedelta(minutes=5, seconds=idx), "192.0.2.20", 42000, "admin", None, "ssh_login", "failure", "srv1"
            ))
        alerts = detect_alerts(events, load_rules(DEFAULT_RULES))
        self.assertEqual(len(alerts), 2)

        by_source = build_incidents(events, alerts, correlate_by="source")
        self.assertEqual(len(by_source), 2)

        by_account = build_incidents(events, alerts, correlate_by="source_or_account")
        self.assertEqual(len(by_account), 1)
        self.assertEqual(by_account[0]["source_ips"], ["192.0.2.10", "192.0.2.20"])
        self.assertEqual(by_account[0]["failed_attempts"], 20)

    def test_web_server_get_and_analyze_api(self):
        server = create_server(host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with urlopen(f"{base}/") as resp:
                self.assertEqual(resp.status, 200)
                page = resp.read().decode("utf-8")
                self.assertIn("MiniSOC Live SSH Log Analyzer", page)

            csv_payload = (
                "timestamp,source_ip,source_port,username,hostname,outcome,user_exists\n"
                + "\n".join(
                    f"2026-12-01T09:00:{sec:02d}Z,203.0.113.5,50000,<script>x</script>,srv,failure,false"
                    for sec in range(10)
                )
            )
            req = Request(
                f"{base}/api/analyze",
                data=json.dumps({"text": csv_payload, "format": "auto", "year": 2026}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["format"], "csv")
                self.assertEqual(data["parsed"], 10)
                self.assertEqual(len(data["alerts"]), 1)
                self.assertEqual(len(data["incidents"]), 1)
                self.assertNotIn("<script>x</script>", data["report_html"])
                self.assertIn("&lt;script&gt;x&lt;/script&gt;", data["report_html"])

            bad_req = Request(
                f"{base}/api/analyze",
                data=json.dumps({"text": "x", "year": 99999}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(bad_req)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()

    def test_render_incidents_backward_compatible_three_args(self):
        html = render_incidents([], 0, 0)
        self.assertIn("0 parsed · 0 ignored · 0 incidents", html)
        self.assertIn("No incidents in this log.", html)
