"""Manual inspection and correlation check on the Loghub OpenSSH_2k sample."""

from collections import Counter
from pathlib import Path
import json
import re

from minisoc.incidents import build_incidents
from minisoc.ingest import read_events
from minisoc.parser import parse_ssh_log
from minisoc.pipeline import DEFAULT_RULES, detect_alerts, load_rules

# Manual ground-truth audit of the 7 source-correlated incidents in OpenSSH_2k.log.
MANUAL_LABELS = {
    ("187.141.143.180", "2020-12-10T09:13:38+00:00"): "TP: automated brute force + invalid-user dictionary probe (53 failures: root, oracle, postgres, redhat, butter, eoor)",
    ("183.62.140.253", "2020-12-10T10:54:50+00:00"): "TP: automated brute force + invalid-user dictionary probe (39 failures: root, oracle, ubuntu, test, dff, zhangyan)",
    ("5.188.10.180", "2020-12-10T08:25:41+00:00"): "TP: brute force + default-credential scan (17 failures: admin, ftp, guest, default, 1234, 0)",
    ("103.99.0.122", "2020-12-10T09:11:34+00:00"): "TP: fast password-spraying / invalid-user burst (7 failures across 6 accounts in 6 seconds)",
    ("103.99.0.122", "2020-12-10T11:03:56+00:00"): "TP: repeat fast password-spraying / invalid-user burst (~2 hours later, same 6 accounts)",
    ("112.95.230.3", "2020-12-10T07:28:16+00:00"): "TP: targeted brute force against root/pgadmin (11 failures)",
    ("185.190.58.151", "2020-12-10T09:11:11+00:00"): "TP: targeted brute force against admin/123 (11 failures)",
}


def audit_public_log(log_path: Path, year: int = 2020) -> dict:
    """Summarize parsed/ignored lines, incidents, correlation modes, and manual labels."""
    lines = log_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    with log_path.open(encoding="utf-8-sig", errors="replace") as stream:
        events, ignored = read_events(stream, "ssh", year)

    ignored_categories = Counter()
    for line in lines:
        if parse_ssh_log(line, year) is not None:
            continue
        match = re.search(r"sshd\[\d+\]: (.+)", line)
        msg = match.group(1) if match else line
        if msg.startswith("pam_unix(sshd:auth): authentication failure"):
            ignored_categories["pam_auth_failure_companion"] += 1
        elif msg.startswith("pam_unix(sshd:auth): check pass;"):
            ignored_categories["pam_check_pass_companion"] += 1
        elif msg.startswith("PAM service(sshd) ignoring"):
            ignored_categories["pam_max_retries_notice"] += 1
        elif msg.startswith("Received disconnect") or msg.startswith("error: Received disconnect"):
            ignored_categories["disconnect_notice"] += 1
        elif msg.startswith("Connection closed"):
            ignored_categories["connection_closed"] += 1
        elif msg.startswith("input_userauth_request: invalid user"):
            ignored_categories["preauth_invalid_user_companion"] += 1
        elif msg.startswith("Invalid user "):
            ignored_categories["standalone_invalid_user_notice"] += 1
        elif msg.startswith("reverse mapping checking"):
            ignored_categories["reverse_dns_warning"] += 1
        elif msg.startswith("Did not receive identification string"):
            ignored_categories["missing_banner_probe"] += 1
        elif msg.startswith("message repeated "):
            ignored_categories["rsyslog_repeated_summary"] += 1
        elif "Failed password for invalid user  " in msg:
            ignored_categories["double_space_invalid_username"] += 1
        else:
            ignored_categories["other"] += 1

    rules = load_rules(DEFAULT_RULES)
    alerts = detect_alerts(events, rules)
    inc_source = build_incidents(events, alerts, evidence_minutes=10, correlate_by="source")
    inc_account = build_incidents(events, alerts, evidence_minutes=10, correlate_by="source_or_account")

    labeled = []
    tp = 0
    for inc in inc_source:
        rationale = MANUAL_LABELS.get((inc["source_ip"], inc["start"]), "Unlabeled")
        is_tp = rationale.startswith("TP:")
        if is_tp:
            tp += 1
        labeled.append({
            "source_ip": inc["source_ip"],
            "start": inc["start"],
            "end": inc["end"],
            "score": inc["score"],
            "severity": inc["severity"],
            "failed_attempts": inc["failed_attempts"],
            "accounts": inc["accounts"],
            "rules": [a["rule"] for a in inc["timeline"]],
            "manual_label": "TP" if is_tp else "FP",
            "rationale": rationale,
        })

    return {
        "parsed": len(events),
        "ignored": ignored,
        "ignored_breakdown": dict(ignored_categories.most_common()),
        "raw_alerts": len(alerts),
        "incidents_by_source": len(inc_source),
        "priority_by_source": sum(i["score"] >= 40 for i in inc_source),
        "incidents_by_source_or_account": len(inc_account),
        "priority_by_source_or_account": sum(i["score"] >= 40 for i in inc_account),
        "manual_precision": round(tp / len(inc_source), 3) if inc_source else None,
        "manual_tp": tp,
        "manual_fp": len(inc_source) - tp,
        "incidents": labeled,
    }


if __name__ == "__main__":
    sample = Path(__file__).resolve().parents[1] / "data" / "sample" / "OpenSSH_2k.log"
    if not sample.exists():
        raise SystemExit(
            f"Missing {sample}. Download Loghub OpenSSH_2k.log first "
            "(see README.md for the PowerShell download command)."
        )
    print(json.dumps(audit_public_log(sample), indent=2))
