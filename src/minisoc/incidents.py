from collections import Counter, defaultdict
from datetime import datetime, timedelta
from html import escape

from .models import SecurityEvent


def _cluster_alerts(alerts: list[dict], correlate_by: str) -> list[list[dict]]:
    """Group sorted alerts within 60 minutes of the first alert in each cluster."""
    if correlate_by not in ("source", "source_or_account"):
        raise ValueError("correlate_by must be 'source' or 'source_or_account'")

    ordered = sorted(alerts, key=lambda item: item["timestamp"])
    if correlate_by == "source":
        grouped = defaultdict(list)
        for alert in ordered:
            grouped[alert["hostname"], alert["source_ip"]].append(alert)
        clusters = []
        for source_alerts in grouped.values():
            groups: list[tuple[datetime, list[dict]]] = []
            for alert in source_alerts:
                ts = datetime.fromisoformat(alert["timestamp"])
                if not groups or ts - groups[-1][0] > timedelta(hours=1):
                    groups.append((ts, []))
                groups[-1][1].append(alert)
            clusters.extend(group for _, group in groups)
        return clusters

    # Cluster alerts per host when they share a source IP or target username within 60 minutes.
    clusters_meta: list[dict] = []
    for alert in ordered:
        ts = datetime.fromisoformat(alert["timestamp"])
        host = alert["hostname"]
        ip = alert["source_ip"]
        user = alert.get("username")
        matched = None
        for cluster in clusters_meta:
            if cluster["hostname"] != host:
                continue
            if ts - cluster["start"] > timedelta(hours=1):
                continue
            if ip in cluster["ips"] or (user and user in cluster["users"]):
                matched = cluster
                break
        if matched is None:
            clusters_meta.append({
                "hostname": host,
                "start": ts,
                "ips": {ip},
                "users": {user} if user else set(),
                "alerts": [alert],
            })
        else:
            matched["ips"].add(ip)
            if user:
                matched["users"].add(user)
            matched["alerts"].append(alert)
    return [item["alerts"] for item in clusters_meta]


def build_incidents(
    events: list[SecurityEvent],
    alerts: list[dict],
    evidence_minutes: int = 10,
    correlate_by: str = "source",
) -> list[dict]:
    """Group alerts within 60 minutes of the first alert and compute risk scores."""
    failures_by_host = defaultdict(list)
    for event in events:
        if event.action == "ssh_login" and event.outcome == "failure":
            failures_by_host[event.hostname].append(event)

    incidents = []
    for timeline in _cluster_alerts(alerts, correlate_by):
        start = datetime.fromisoformat(timeline[0]["timestamp"])
        end = datetime.fromisoformat(timeline[-1]["timestamp"])
        hostname = timeline[0]["hostname"]
        source_ips = sorted({alert["source_ip"] for alert in timeline})
        alert_users = {alert["username"] for alert in timeline if "username" in alert}

        # Recover threshold evidence preceding the first alert.
        evidence_start = start - timedelta(minutes=evidence_minutes)
        failures = [
            event for event in failures_by_host[hostname]
            if evidence_start <= event.timestamp <= end
            and (
                event.source_ip in source_ips
                or (correlate_by == "source_or_account" and event.username in alert_users)
            )
        ]
        failed_accounts = {event.username for event in failures}
        accounts = sorted(failed_accounts | alert_users)
        factors = {
            "Failure volume": round(25 * min(1, len(failures) / 50), 2),
            "Account breadth": round(20 * min(1, len(failed_accounts) / 20), 2),
            "Success after brute force": 30 if any(
                alert["rule"] == "R4" for alert in timeline
            ) else 0,
            "Sensitive account name": 15 if {"admin", "root"}.intersection(accounts) else 0,
            "New source for account": 10 if any(
                alert["rule"] == "R5" for alert in timeline
            ) else 0,
        }
        score = round(sum(factors.values()), 2)
        severity = "high" if score >= 70 else "medium" if score >= 40 else "low"
        incidents.append({
            "hostname": hostname,
            "source_ip": ", ".join(source_ips),
            "source_ips": source_ips,
            "start": start.isoformat(),
            "end": end.isoformat(),
            "failed_attempts": len(failures),
            "accounts": accounts,
            "score": score,
            "severity": severity,
            "factors": factors,
            "timeline": timeline,
        })
    return sorted(incidents, key=lambda item: (-item["score"], item["start"]))


def _render_activity_svg(events: list[SecurityEvent]) -> str:
    """Render an inline SVG bar chart of login outcomes grouped into time buckets."""
    if not events:
        return ""
    ordered = sorted(events, key=lambda e: e.timestamp)
    t_min = ordered[0].timestamp
    t_max = ordered[-1].timestamp
    span = max((t_max - t_min).total_seconds(), 60.0)
    buckets = 12
    fail_counts = [0] * buckets
    ok_counts = [0] * buckets
    for event in ordered:
        rel = (event.timestamp - t_min).total_seconds() / span
        idx = min(buckets - 1, max(0, int(rel * buckets)))
        if event.outcome == "failure":
            fail_counts[idx] += 1
        else:
            ok_counts[idx] += 1

    max_val = max((f + s for f, s in zip(fail_counts, ok_counts)), default=1) or 1
    width, height = 840, 140
    pad_l, pad_r, pad_t, pad_b = 36, 16, 18, 28
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    bar_step = plot_w / buckets
    bar_w = max(12, bar_step * 0.68)

    bars = []
    for i in range(buckets):
        f_cnt, s_cnt = fail_counts[i], ok_counts[i]
        total = f_cnt + s_cnt
        x = pad_l + i * bar_step + (bar_step - bar_w) / 2
        f_h = (f_cnt / max_val) * plot_h
        s_h = (s_cnt / max_val) * plot_h
        y_s = pad_t + plot_h - s_h
        y_f = y_s - f_h
        if s_h > 0:
            bars.append(
                f'<rect x="{x:.1f}" y="{y_s:.1f}" width="{bar_w:.1f}" height="{s_h:.1f}" '
                f'fill="#137773" rx="2"><title>Bucket {i + 1}: {s_cnt} success</title></rect>'
            )
        if f_h > 0:
            bars.append(
                f'<rect x="{x:.1f}" y="{y_f:.1f}" width="{bar_w:.1f}" height="{f_h:.1f}" '
                f'fill="#c0392b" rx="2"><title>Bucket {i + 1}: {f_cnt} failures</title></rect>'
            )
        if total > 0:
            bars.append(
                f'<text x="{x + bar_w / 2:.1f}" y="{y_f - 3:.1f}" text-anchor="middle" '
                f'font-size="10" fill="#415a6c">{total}</text>'
            )

    start_lbl = escape(t_min.strftime("%Y-%m-%d %H:%M UTC"))
    end_lbl = escape(t_max.strftime("%Y-%m-%d %H:%M UTC"))
    return (
        '<section class="chart-card">'
        '<div class="chart-head"><h2>Login Activity Over Time</h2>'
        '<span class="legend"><i class="dot fail"></i>Failure '
        '<i class="dot ok"></i>Success</span></div>'
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Login activity over time">'
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" '
        'stroke="#cbd5e1" stroke-width="1"/>'
        f'<text x="4" y="{pad_t + 8}" font-size="10" fill="#64748b">{max_val}</text>'
        f'<text x="4" y="{pad_t + plot_h}" font-size="10" fill="#64748b">0</text>'
        + "".join(bars)
        + f'<text x="{pad_l}" y="{height - 6}" font-size="10" fill="#64748b">{start_lbl}</text>'
        f'<text x="{width - pad_r}" y="{height - 6}" text-anchor="end" font-size="10" '
        f'fill="#64748b">{end_lbl}</text>'
        "</svg></section>"
    )


def render_incidents(
    incidents: list[dict],
    parsed: int,
    ignored: int,
    events: list[SecurityEvent] | None = None,
) -> str:
    sev_counts = Counter(item["severity"] for item in incidents)
    rule_counts = Counter(
        alert["rule"] for item in incidents for alert in item["timeline"]
    )
    summary_bits = [
        f"High: {sev_counts['high']}",
        f"Medium: {sev_counts['medium']}",
        f"Low: {sev_counts['low']}",
    ]
    if rule_counts:
        summary_bits.append(
            "Rules: " + ", ".join(f"{rule} ({rule_counts[rule]})" for rule in sorted(rule_counts))
        )

    cards = []
    for incident in incidents:
        factors = "".join(
            f"<li>{escape(label)} +{points:g}</li>"
            for label, points in incident["factors"].items()
        )
        timeline = "".join(
            f'<li><time>{escape(alert["timestamp"])}</time> '
            f'{escape(alert["rule"])} {escape(alert.get("username", "Multiple accounts"))} '
            f'({escape(alert["source_ip"])})</li>'
            for alert in incident["timeline"]
        )
        cards.append(f"""
        <article data-severity="{incident["severity"]}">
          <h2>{escape(incident["hostname"])} · {escape(incident["source_ip"])}</h2>
          <p><strong>{incident["score"]:g} / 100 · {incident["severity"]}</strong></p>
          <p>{incident["failed_attempts"]} failures · {len(incident["accounts"])} accounts</p>
          <p>{escape(", ".join(incident["accounts"]))}</p>
          <div class="details">
            <section><h3>Score breakdown</h3><ul>{factors}</ul></section>
            <section><h3>Alert timeline</h3><ol>{timeline}</ol></section>
          </div>
        </article>""")
    body = "".join(cards) or "<p>No incidents in this log.</p>"
    chart_html = _render_activity_svg(events) if events else ""
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MiniSOC Incident Queue</title>
<style>
body {{ font: 16px/1.55 system-ui,sans-serif; background:#edf2f6; color:#102637; margin:0; }}
main {{ max-width: 920px; padding: 2rem 1rem; margin:auto; }}
article {{ background:white; border-left:5px solid #137773; margin:1rem 0; padding:1rem 1.4rem; border-radius:4px; box-shadow:0 1px 3px rgba(16,38,55,.08); }}
article[data-severity="high"] {{ border-left-color:#c0392b; }}
article[data-severity="medium"] {{ border-left-color:#d97706; }}
article[data-severity="low"] {{ border-left-color:#137773; }}
.chart-card {{ background:white; padding:1rem 1.4rem; margin:1rem 0; border-radius:4px; box-shadow:0 1px 3px rgba(16,38,55,.08); }}
.chart-head {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:.5rem; }}
.chart-head h2 {{ margin:0; font-size:1.05rem; }}
.legend {{ font-size:.85rem; color:#415a6c; display:flex; gap:.75rem; align-items:center; }}
.dot {{ display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:4px; }}
.dot.fail {{ background:#c0392b; }}
.dot.ok {{ background:#137773; }}
.summary-bar {{ font-size:.92rem; color:#334e68; margin:.25rem 0 1rem; }}
h1,h2,h3 {{ line-height:1.2; }}
strong {{ color:#08615e; }}
article[data-severity="high"] strong {{ color:#a93226; }}
article[data-severity="medium"] strong {{ color:#b45309; }}
.details {{ display:flex; flex-wrap:wrap; gap:1rem 2rem; }}
time {{ font-family:monospace; }}
label {{ display:inline-block; margin:0 1rem 0.5rem 0; }}
input,select {{ font:inherit; padding:0.3rem; }}
[hidden] {{ display:none; }}
</style>
<main><h1>MiniSOC Incident Queue</h1>
<p>{parsed} parsed · {ignored} ignored · {len(incidents)} incidents</p>
<p class="summary-bar">{escape(" · ".join(summary_bits))}</p>
{chart_html}
<label>Search incidents <input type="search" id="query" placeholder="IP, account or rule"></label>
<label>Severity <select id="severity">
<option value="">All</option><option>high</option><option>medium</option><option>low</option>
</select></label>
<p id="no-match" hidden>No incidents match these filters.</p>
{body}</main>
<script>
const query = document.getElementById("query");
const severity = document.getElementById("severity");
const cards = Array.from(document.querySelectorAll("article"));
function filterQueue() {{
  const term = query.value.trim().toLowerCase();
  for (const card of cards) {{
    const match = card.textContent.toLowerCase().includes(term);
    card.hidden = !match || Boolean(severity.value && card.dataset.severity !== severity.value);
  }}
  document.getElementById("no-match").hidden = cards.length === 0 || cards.some(card => !card.hidden);
}}
query.addEventListener("input", filterQueue);
severity.addEventListener("change", filterQueue);
</script></html>
"""
