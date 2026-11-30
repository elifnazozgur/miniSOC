"""Generate fixed synthetic episodes and report episode-level confusion counts."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random

from minisoc.incidents import build_incidents
from minisoc.ingest import read_events
from minisoc.models import SecurityEvent
from minisoc.pipeline import DEFAULT_RULES, detect_alerts, load_rules


def generate(split):
    rng = random.Random(20261201 if split == "test" else 20261127)
    patterns = {
        "burst_success": True, "burst_only": True, "multi_account": True,
        "low_rate": True, "routine": False, "mistypes": False,
        "invalid_burst": True, "invalid_typos": False,
        "shared_source": False, "new_address": False,
    }
    labels = {}
    events = []
    for day in range(7):
        for index, (pattern, suspicious) in enumerate(patterns.items()):
            start = datetime(2026, 11, 17 if split == "dev" else 24, tzinfo=timezone.utc)
            start += timedelta(days=day, hours=index * 2)
            host = f"{split}-{day}-{pattern}"
            ip = "192.0.2.10"
            labels[host] = suspicious

            def add(seconds, account, outcome="failure", address=ip, user_exists=None):
                events.append(SecurityEvent(
                    start + timedelta(seconds=seconds), address, 42000, account,
                    user_exists, "ssh_login", outcome, host,
                ))

            if pattern in ("burst_success", "burst_only", "low_rate"):
                account = rng.choice(("admin", "admin", "alice"))
                stride = 360 if pattern == "low_rate" else rng.randint(2, 8)
                for attempt in range(rng.randint(10, 18)):
                    add(attempt * stride, account)
                if pattern == "burst_success":
                    add(160, account, "success")
            elif pattern in ("multi_account", "shared_source"):
                for account in range(rng.randint(5, 10)):
                    add(account * rng.randint(2, 5), f"user{account + day * 5}")
            elif pattern in ("invalid_burst", "invalid_typos"):
                count = 5 if pattern == "invalid_burst" else 3
                for account in range(count):
                    add(account * 3, f"unknown{account}", user_exists=False)
            elif pattern == "new_address":
                add(0, "alice", "success", "192.0.2.11")
                add(120, "alice", "success")
            else:
                for attempt in range(rng.randint(2, 6) if pattern == "mistypes" else 0):
                    add(attempt * 3, "alice")
                add(30, "alice", "success")
    return events, labels


def metrics(labels, predicted):
    counts = Counter()
    for host, suspicious in labels.items():
        if suspicious:
            counts["tp" if host in predicted else "fn"] += 1
        else:
            counts["fp" if host in predicted else "tn"] += 1
    tp, fp, fn, tn = (counts[key] for key in ("tp", "fp", "fn", "tn"))
    return dict(tp=tp, fp=fp, fn=fn, tn=tn,
                precision=round(tp / (tp + fp), 3) if tp + fp else None,
                recall=round(tp / (tp + fn), 3),
                fpr=round(fp / (tn + fp), 3))


def summarize(labels, rows):
    return {"review_items": len(rows),
            **metrics(labels, {row["hostname"] for row in rows})}


def ablation(events, labels, rules):
    alerts = detect_alerts(events, rules)
    original = [alert for alert in alerts if alert["rule"] in ("R1", "R2", "R4")]
    with_invalid = [alert for alert in alerts if alert["rule"] != "R5"]
    evidence_minutes = max(
        rules[name]["window_minutes"] for name in ("R1", "R2", "R3")
    )
    original_incidents = build_incidents(
        events, original, max(rules[name]["window_minutes"] for name in ("R1", "R2"))
    )
    incidents = build_incidents(events, with_invalid, evidence_minutes)
    stages = {
        "original_three_rules": original,
        "original_three_add_correlation": original_incidents,
        "original_three_add_score_cutoff_40": [
            item for item in original_incidents if item["score"] >= 40
        ],
        "add_R3": with_invalid,
        "add_R3_and_correlation": incidents,
        "add_R3_correlation_and_score_cutoff_40": [
            item for item in incidents if item["score"] >= 40
        ],
        "all_five_rules": alerts,
    }
    return {name: summarize(labels, rows) for name, rows in stages.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-log", type=Path)
    parser.add_argument("--year", type=int, default=2020)
    parser.add_argument("--llm-rules", type=Path, help="Unedited LLM YAML rule file")
    options = parser.parse_args()
    rules = load_rules(DEFAULT_RULES)
    try:
        llm_rules = load_rules(options.llm_rules) if options.llm_rules else None
    except (OSError, ValueError) as error:
        parser.error(str(error))
    output = {}
    for split in ("dev", "test"):
        events, labels = generate(split)
        output[split] = {
            "episodes": len(labels), "events": len(events),
            "stages": ablation(events, labels, rules),
        }
        if split == "test" and llm_rules is not None:
            generated = ablation(events, labels, llm_rules)
            output["llm_comparison"] = {
                "manual": output[split]["stages"]["all_five_rules"],
                "llm": generated["all_five_rules"],
                "llm_stages": generated,
            }

    if options.public_log:
        with options.public_log.open(encoding="utf-8-sig", errors="replace") as stream:
            events, ignored = read_events(stream, "ssh", options.year)
        alerts = detect_alerts(events, rules)
        incidents = build_incidents(events, alerts)
        output["public_log"] = {
            "parsed": len(events), "ignored": ignored,
            "raw_alerts": len(alerts), "alerts_by_rule": dict(Counter(a["rule"] for a in alerts)),
            "incidents": len(incidents),
            "priority": sum(i["score"] >= 40 for i in incidents),
        }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
