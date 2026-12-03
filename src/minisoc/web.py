"""Local interactive web analyzer for MiniSOC."""

from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import json
from pathlib import Path
from typing import Any
import webbrowser

from .incidents import build_incidents, render_incidents
from .ingest import read_events
from .pipeline import DEFAULT_RULES, detect_alerts, load_rules

MAX_PAYLOAD_BYTES = 5 * 1024 * 1024
DEFAULT_SAMPLE = Path(__file__).resolve().parents[2] / "demo" / "auth.log.sample"


def detect_input_format(text: str, requested: str = "auto") -> str:
    """Infer ssh, csv, or json from payload content when format is 'auto'."""
    if requested in ("ssh", "csv", "json"):
        return requested
    if requested != "auto":
        raise ValueError("Format must be auto, ssh, csv, or json")
    stripped = text.lstrip()
    if stripped.startswith("["):
        return "json"
    first_line = stripped.splitlines()[0].lower() if stripped else ""
    if "timestamp" in first_line and "source_ip" in first_line and "," in first_line:
        return "csv"
    return "ssh"


def analyze_text(
    text: str,
    input_format: str = "auto",
    year: int = 2026,
    rules: dict | None = None,
    correlate_by: str = "source",
) -> dict[str, Any]:
    """Parse log text, run detection rules, build incidents, and render HTML."""
    if not 1 <= year <= 9999:
        raise ValueError("Year must be between 1 and 9999")
    active_rules = rules if rules is not None else load_rules(DEFAULT_RULES)
    resolved_format = detect_input_format(text, input_format)
    events, ignored = read_events(StringIO(text), resolved_format, year)
    alerts = detect_alerts(events, active_rules)
    evidence_minutes = max(
        active_rules[name]["window_minutes"] for name in ("R1", "R2", "R3")
    )
    incidents = build_incidents(
        events, alerts, evidence_minutes=evidence_minutes, correlate_by=correlate_by
    )
    report_html = render_incidents(incidents, len(events), ignored, events=events)
    return {
        "format": resolved_format,
        "parsed": len(events),
        "ignored": ignored,
        "alerts": alerts,
        "incidents": incidents,
        "report_html": report_html,
    }


def _page_html(sample_text: str) -> str:
    sample_json = json.dumps(sample_text)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MiniSOC Live Analyzer</title>
<style>
  :root {{ --bg:#edf2f6; --card:#ffffff; --ink:#102637; --accent:#137773; --accent-dark:#08615e; }}
  * {{ box-sizing:border-box; }}
  body {{ font:15px/1.5 system-ui,sans-serif; background:var(--bg); color:var(--ink); margin:0; }}
  header {{ background:#102637; color:white; padding:1rem 1.5rem; }}
  header h1 {{ margin:0; font-size:1.35rem; }}
  header p {{ margin:.25rem 0 0; color:#cbd5e1; font-size:.9rem; }}
  main {{ max-width:1100px; margin:1.25rem auto; padding:0 1rem 2rem; display:grid; gap:1rem; }}
  .panel {{ background:var(--card); border-radius:6px; padding:1.1rem 1.3rem; box-shadow:0 1px 3px rgba(16,38,55,.08); }}
  textarea {{ width:100%; min-height:170px; font:13px/1.45 ui-monospace,Consolas,monospace; padding:.65rem; border:1px solid #cbd5e1; border-radius:4px; resize:vertical; }}
  .controls {{ display:flex; flex-wrap:wrap; gap:.65rem; align-items:center; margin:.75rem 0; }}
  select,input[type=number],input[type=file] {{ font:inherit; padding:.35rem .5rem; border:1px solid #cbd5e1; border-radius:4px; background:white; }}
  button {{ font:inherit; font-weight:600; padding:.45rem .9rem; border-radius:4px; border:1px solid var(--accent); cursor:pointer; background:white; color:var(--accent-dark); }}
  button.primary {{ background:var(--accent); color:white; }}
  button.primary:hover {{ background:var(--accent-dark); }}
  button:hover {{ background:#f0fdfa; }}
  .status {{ font-size:.9rem; color:#334e68; margin:.35rem 0 0; }}
  .error {{ color:#b91c1c; font-weight:600; }}
  .tabs {{ display:flex; gap:.5rem; margin-bottom:.75rem; }}
  .tabs button.active {{ background:#102637; color:white; border-color:#102637; }}
  iframe {{ width:100%; min-height:540px; border:1px solid #cbd5e1; border-radius:4px; background:#edf2f6; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:1rem; border-radius:4px; overflow:auto; max-height:480px; font-size:13px; }}
  [hidden] {{ display:none; }}
</style>
</head>
<body>
<header>
  <h1>MiniSOC Live SSH Log Analyzer</h1>
  <p>Paste raw OpenSSH, CSV, or JSON logs, upload a file, or replay an attack sequence to inspect live alerts and risk-ranked incident cards.</p>
</header>
<main>
  <section class="panel">
    <div class="controls">
      <button type="button" id="load-sample">Load Demo Sample</button>
      <button type="button" id="inject-attack">Inject Live Attack Replay</button>
      <label>Upload file <input type="file" id="file-input" accept=".log,.txt,.csv,.json"></label>
    </div>
    <textarea id="log-input" placeholder="Paste OpenSSH auth.log lines, CSV, or JSON here..."></textarea>
    <div class="controls">
      <label>Format
        <select id="format">
          <option value="auto">Auto-detect</option>
          <option value="ssh">OpenSSH</option>
          <option value="csv">CSV</option>
          <option value="json">JSON</option>
        </select>
      </label>
      <label>Year <input type="number" id="year" value="2026" min="1" max="9999" style="width:5.5rem"></label>
      <label>Correlation
        <select id="correlate-by">
          <option value="source">Host + Source IP (Default)</option>
          <option value="source_or_account">Host + Source IP or Target Account</option>
        </select>
      </label>
      <button type="button" class="primary" id="analyze-btn">Analyze Logs</button>
    </div>
    <p id="status" class="status"></p>
  </section>

  <section class="panel" id="results-panel" hidden>
    <div class="tabs">
      <button type="button" class="active" id="tab-queue">Incident Queue</button>
      <button type="button" id="tab-json">Raw Alerts JSON</button>
    </div>
    <iframe id="queue-frame" title="Incident Queue" sandbox="allow-scripts"></iframe>
    <pre id="json-output" hidden></pre>
  </section>
</main>
<script>
const SAMPLE = {sample_json};
const logInput = document.getElementById("log-input");
const statusEl = document.getElementById("status");
const resultsPanel = document.getElementById("results-panel");
const queueFrame = document.getElementById("queue-frame");
const jsonOutput = document.getElementById("json-output");
const tabQueue = document.getElementById("tab-queue");
const tabJson = document.getElementById("tab-json");

if (SAMPLE) logInput.value = SAMPLE;

document.getElementById("load-sample").addEventListener("click", () => {{
  logInput.value = SAMPLE;
  analyze();
}});

document.getElementById("inject-attack").addEventListener("click", () => {{
  const lines = [];
  for (let s = 0; s < 12; s++) {{
    const sec = String(s).padStart(2, "0");
    lines.push(`Dec  3 14:10:${{sec}} prod-ssh sshd[999]: Failed password for root from 203.0.113.77 port 51234 ssh2`);
  }}
  for (let i = 0; i < 5; i++) {{
    const sec = String(20 + i).padStart(2, "0");
    lines.push(`Dec  3 14:10:${{sec}} prod-ssh sshd[999]: Failed password for invalid user svc${{i}} from 203.0.113.77 port 51234 ssh2`);
  }}
  lines.push("Dec  3 14:11:05 prod-ssh sshd[999]: Accepted password for root from 203.0.113.77 port 51234 ssh2");
  logInput.value = (logInput.value.trim() ? logInput.value.trim() + "\\n" : "") + lines.join("\\n");
  analyze();
}});

document.getElementById("file-input").addEventListener("change", async (event) => {{
  const file = event.target.files[0];
  if (!file) return;
  logInput.value = await file.text();
  analyze();
}});

tabQueue.addEventListener("click", () => {{
  tabQueue.classList.add("active");
  tabJson.classList.remove("active");
  queueFrame.hidden = false;
  jsonOutput.hidden = true;
}});

tabJson.addEventListener("click", () => {{
  tabJson.classList.add("active");
  tabQueue.classList.remove("active");
  queueFrame.hidden = true;
  jsonOutput.hidden = false;
}});

async function analyze() {{
  statusEl.classList.remove("error");
  statusEl.textContent = "Analyzing...";
  try {{
    const response = await fetch("/api/analyze", {{
      method: "POST",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{
        text: logInput.value,
        format: document.getElementById("format").value,
        year: Number(document.getElementById("year").value),
        correlate_by: document.getElementById("correlate-by").value
      }})
    }});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Analysis failed");
    statusEl.textContent = `Format: ${{data.format}} · ${{data.parsed}} parsed · ${{data.ignored}} ignored · ${{data.alerts.length}} alerts · ${{data.incidents.length}} incidents`;
    queueFrame.srcdoc = data.report_html;
    jsonOutput.textContent = JSON.stringify({{
      parsed: data.parsed,
      ignored: data.ignored,
      alerts: data.alerts,
      incidents: data.incidents
    }}, null, 2);
    resultsPanel.hidden = false;
  }} catch (err) {{
    statusEl.classList.add("error");
    statusEl.textContent = err.message;
  }}
}}

document.getElementById("analyze-btn").addEventListener("click", analyze);
if (logInput.value.trim()) analyze();
</script>
</body>
</html>
"""


class MiniSOCRequestHandler(BaseHTTPRequestHandler):
    """Serve the local interactive MiniSOC web page and analysis API."""

    def __init__(self, *args, rules: dict, sample_text: str, **kwargs):
        self.rules = rules
        self.sample_text = sample_text
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args) -> None:
        return  # Keep terminal output quiet during local demos and tests.

    def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path not in ("/", "/index.html"):
            self._send_bytes(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"Not found"}')
            return
        body = _page_html(self.sample_text).encode("utf-8")
        self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", body)

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self._send_bytes(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"Not found"}')
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"Invalid Content-Length"}')
            return
        if length <= 0 or length > MAX_PAYLOAD_BYTES:
            self._send_bytes(
                HTTPStatus.BAD_REQUEST,
                "application/json",
                b'{"error":"Payload must be between 1 byte and 5 MB"}',
            )
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
                raise ValueError("Request body must include a string 'text' field")
            year = payload.get("year", 2026)
            if type(year) is not int:
                raise ValueError("Year must be an integer")
            result = analyze_text(
                text=payload["text"],
                input_format=payload.get("format", "auto"),
                year=year,
                rules=self.rules,
                correlate_by=payload.get("correlate_by", "source"),
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            err = json.dumps({"error": str(error)}).encode("utf-8")
            self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json", err)
            return

        body = json.dumps(result).encode("utf-8")
        self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", body)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    rules_path: Path = DEFAULT_RULES,
    sample_path: Path = DEFAULT_SAMPLE,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for MiniSOC."""
    rules = load_rules(rules_path)
    sample_text = (
        sample_path.read_text(encoding="utf-8", errors="replace")
        if sample_path.exists()
        else ""
    )
    handler = partial(MiniSOCRequestHandler, rules=rules, sample_text=sample_text)
    return ThreadingHTTPServer((host, port), handler)


def run_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    rules_path: Path = DEFAULT_RULES,
    sample_path: Path = DEFAULT_SAMPLE,
    open_browser: bool = False,
) -> None:
    """Start the local MiniSOC interactive web server until interrupted."""
    server = create_server(host=host, port=port, rules_path=rules_path, sample_path=sample_path)
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}/"
    print(f"MiniSOC web dashboard running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
