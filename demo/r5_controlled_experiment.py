"""Controlled 4-case ablation for R5 minimum_known_sources (1 vs 2)."""

from datetime import datetime, timedelta, timezone
import json

from minisoc.detection import detect_new_source
from minisoc.models import SecurityEvent


def run_r5_controlled() -> dict:
    """Evaluate MiniSOC (min=1) vs Claude (min=2) on 4 controlled new-IP cases."""
    base = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    cases = [
        ("benign_1_known", False, 1),
        ("unauthorized_1_known", True, 1),
        ("benign_2_known", False, 2),
        ("unauthorized_2_known", True, 2),
    ]
    results = {}
    for name, min_known in [("minisoc_min_1", 1), ("claude_min_2", 2)]:
        tp = fp = fn = tn = 0
        per_case = []
        for idx, (label, is_unauthorized, prior_count) in enumerate(cases):
            host = f"r5-case-{idx}"
            events = [
                SecurityEvent(
                    base + timedelta(hours=i),
                    f"192.0.2.{10 + i}",
                    42000,
                    "alice",
                    True,
                    "ssh_login",
                    "success",
                    host,
                )
                for i in range(prior_count)
            ]
            events.append(
                SecurityEvent(
                    base + timedelta(hours=prior_count + 1),
                    "203.0.113.50",
                    42000,
                    "alice",
                    True,
                    "ssh_login",
                    "success",
                    host,
                )
            )
            alerts = detect_new_source(events, minimum_known_sources=min_known)
            flagged = len(alerts) > 0
            if is_unauthorized:
                if flagged:
                    tp += 1
                else:
                    fn += 1
            else:
                if flagged:
                    fp += 1
                else:
                    tn += 1
            per_case.append({
                "case": label,
                "unauthorized": is_unauthorized,
                "prior_known_ips": prior_count,
                "flagged": flagged,
            })
        results[name] = {
            "minimum_known_sources": min_known,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(tp / (tp + fp), 3) if (tp + fp) else None,
            "recall": round(tp / (tp + fn), 3) if (tp + fn) else None,
            "cases": per_case,
        }
    return results


if __name__ == "__main__":
    print(json.dumps(run_r5_controlled(), indent=2))
