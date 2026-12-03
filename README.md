# miniSOC
Lightweight SSH security monitoring, threat detection, incident correlation, and risk scoring platform.

## Run the SSH log detector

From the repository root with Python 3.10 or newer, install the YAML dependency
once using `python -m pip install -r requirements.txt`.

```sh
PYTHONPATH=src python -m minisoc path/to/auth.log --year 2026 --db alerts.sqlite3
PYTHONPATH=src python -m minisoc --serve
PYTHONPATH=src python -m unittest discover -s tests -v
```

In PowerShell, first run `$env:PYTHONPATH = "src"`, then run the Python
commands without the `PYTHONPATH=src` prefix.

The CLI supports file paths or `-` (stdin), and outputs JSON with parsed and
ignored line counts and ordered alerts. Omit `--db` for JSON output alone. The
SQLite `alerts` table keeps one row per rule, timestamp, host, source IP and
username (where applicable). Running the same file again updates matching rows.
Pass `--serve` to launch the local interactive web analyzer (`http://127.0.0.1:8000`)
where logs can be pasted, uploaded, or replayed live. Pass `--correlate-by
source_or_account` to also merge alerts sharing a target username on the same
host within 60 minutes.

R1 flags repeated failures for one account. R2 flags failures across
multiple accounts. R3 flags a burst of five distinct explicitly invalid
usernames within five minutes on one host and source IP. R4 flags the first successful password login for the
same host, IP and account strictly after an R1 alert and within ten
minutes of it. An R4 alert indicates a login worth reviewing.

The parser expects classic OpenSSH password log lines and interprets
timestamps as UTC. Use one input year per file and pass it explicitly
for historical logs. Analyses use the records in the input file.
## Final demo

From PowerShell at the repository root:

```powershell
$env:PYTHONPATH = "src"
python -m minisoc demo/auth.log.sample --year 2026 --db demo-alerts.sqlite3 --html demo-incidents.html
Invoke-Item demo-incidents.html
python -m unittest discover -s tests -v
```

The queue groups alerts by host and source IP over a 60-minute window
anchored to the first alert. It ranks incidents with an additive score
using failure volume, account breadth, an R4 success, and the presence
of the names admin or root. The latter is a name-based proxy. The score
uses a 0–100 scale and fixed weights. A new successful source adds 10 points.
Each card shows its factor contributions and alert timeline. The browser allows filtering by severity and searching by IP, account or rule.
The database stores raw alerts. The HTML queue is generated from the current run.

### Labelled demo replay

All records are synthetic and use documentation IP addresses. Each IP
in this fixture represents one prelabelled episode on the same host.

| IP | Episode label | Baseline alerts | Ranked queue |
| --- | --- | --- | --- |
| 192.0.2.10 | Suspicious burst followed by success | R1, R2, R4 | 58.5, medium |
| 192.0.2.20 | Benign shared-source activity | R2 | 7.5, low |
| 192.0.2.30 | Benign routine login | None | No incident |
| 192.0.2.40 | Simulated low-rate hostile activity | None | No incident |

The baseline treats any rule firing as an episode-level positive. The
ranked queue counts medium and high as positive (score ≥40). In this
four-episode demonstration, the baseline gives TP/FP/FN/TN = 1/1/1/1,
and the ranked queue gives 1/0/1/2. Raw alerts are reduced from four
entries to two incident cards, with one card at medium priority. These
illustrative counts describe this fixture.

## Inputs and rule configuration

The CLI recognizes `.csv` and `.json` extensions or accepts
`--format ssh|csv|json`. CSV uses column headers and JSON uses an array of
objects. Required fields are `timestamp` (ISO 8601 with an offset),
`source_ip`, `source_port`, `username`, `hostname`, and `outcome`
(`success` or `failure`). Optional fields are `action` (`ssh_login`)
and `user_exists` (boolean or empty/null). Invalid records count as ignored.

`src/minisoc/rules.yaml` contains the default rule metadata and executable
parameters. Pass `--rules PATH` to try another configuration. The YAML
structure borrows Sigma conventions. Python implements the windowed logic.
R4 is the success-after-brute-force rule previously called R3. R5 learns
previous successful source addresses per account and host within each
input file. The first success seeds history. Credential stuffing would
require additional telemetry about credentials.

## Reproduce evaluation

In PowerShell at the repository root:

```powershell
$env:PYTHONPATH = "src"
python demo/evaluate.py
python demo/evaluate.py --public-log path/to/OpenSSH_2k.log
```

The generator uses separate fixed seeds and dates for development and test.
Each synthetic episode has a distinct host so alert-to-episode matching is
unambiguous. The test has 70 episodes (35 positive and 35 benign).
The original rule set is R1, R2 and R4. R5 is held outside the staged
comparison so the effect of the invalid-user R3 can be isolated.

| Stage | Review items | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original three rules | 42 alerts | 28 | 7 | 7 | 28 |
| Original three + correlation | 35 incidents | 28 | 7 | 7 | 28 |
| Original three + correlation + score ≥40 | 7 priority incidents | 7 | 0 | 28 | 35 |
| Original three + R3 | 49 alerts | 28 | 7 | 7 | 28 |
| Original three + R3 + correlation | 35 incidents | 28 | 7 | 7 | 28 |
| Original three + R3 + correlation + score ≥40 | 7 priority incidents | 7 | 0 | 28 | 35 |

R3 adds explicit invalid-account evidence to seven episodes already flagged by
R2. At the current settings every R3 episode has enough distinct failures
to also meet R2, whose time window is longer. Compare review items between
stages on the same episodes so duplicate alerts do not inflate true positives.

Public sample: [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH).
With all five rules the sample produced 518 parsed records, 1,482 ignored
lines, 15 alerts and 7 source-correlated incidents (6 when also correlating by
target account), of which 2 met the priority cutoff (`score >= 40`). Manual
inspection of all 7 flagged incidents in `demo/d2_manual_audit.py` confirmed
7/7 true hostile brute-force/spraying bursts (`100%` precision among flagged
cards).

## LLM comparison & R5 controlled follow-up

The contents of `demo/llm_prompt.txt` were sent to Gemini, ChatGPT, and Claude
in fresh sessions, saving their unedited rule parameter sets under
`demo/llm_rules/` (`gemini.yaml`, `chatgpt.yaml`, `claude.yaml`). Run:

```powershell
$env:PYTHONPATH = "src"
python demo/evaluate.py --llm-rules demo/llm_rules/claude.yaml
python demo/r5_controlled_experiment.py
# Download the Loghub sample first on a fresh clone (excluded by .gitignore *.log):
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log" -OutFile "data/sample/OpenSSH_2k.log"
python demo/d2_manual_audit.py
```

On the 70-episode test split, all five rules yielded:
- **Manual defaults:** 56 alerts, TP=28, FP=14, Precision=66.7%, Recall=80.0%
- **Gemini:** 62 alerts, TP=28, FP=17, Precision=62.2%, Recall=80.0%
- **ChatGPT:** 46 alerts, TP=27, FP=12, Precision=69.2%, Recall=77.1%
- **Claude:** 49 alerts, TP=28, FP=7, Precision=80.0%, Recall=80.0%

Because the 70-episode set contains only benign new-IP logins, `demo/r5_controlled_experiment.py`
tests R5 (`minimum_known_sources`: 1 vs. 2) across 4 controlled cases (1 vs. 2 prior IPs,
benign vs. unauthorized). Raising the requirement to 2 known IPs cut 1 false positive
but missed 1 unauthorized login (`Recall: 100% -> 50%`). All consolidated outputs are
stored in `demo/evaluation_results.json`. The prompt measures LLM-generated rule parameters
on a shared Python engine rather than generic stateless Sigma transpilation.
