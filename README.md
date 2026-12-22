Sentinel Graph

**Graph-based login threat detection with explainable alerts.**
Sentinel Graph reads authentication logs, finds suspicious login behaviour with four transparent rules plus an Isolation Forest, scores every incident out of 100, explains *why* in plain English, and maps it to MITRE ATT&CK.

<!-- Add a screenshot: docs/dashboard.png -->
<img width="1885" height="636" alt="image" src="https://github.com/user-attachments/assets/b437da07-5682-4169-b9a9-e26fbf569e21" />
<img width="1892" height="655" alt="image" src="https://github.com/user-attachments/assets/d3f78c54-4b9d-47b0-8cd6-944ae74eb5e7" />



## Try it in one command

```
docker compose -f docker-compose.app.yml up --build
```

Open <http://localhost:8000/dashboard/>. The first start makes demo data and runs the detection (about a minute).

**Windows shortcut:** put `setup_sentinel.bat` next to `docker-compose.app.yml` and double-click it. It asks for an admin and a viewer password, writes `.env` (which is git-ignored), and starts the app.

Features: overview and incident stories with plain-language explanations, graph investigation, custom and advanced hunting (query builder and hunting graph), failed-login spike alerts and a 24-hour forecast, MITRE ATT&CK coverage, watchlists, notebooks, schema-change warnings on upload, and Excel and PDF exports.

## What it does

| Step | What happens |
|---|---|
| 1. Clean | `ingest.py` keeps LogOn rows, drops duplicates and bad rows, writes a validation report |
| 2. Detect | Four rules look for known attack patterns (below) |
| 3. Score | Alerts on the same user or computer within 6 hours merge into one incident. Score = points of the distinct rules that fired, capped at 100. Low 0-24, Medium 25-44, High 45+ |
| 4. Machine learning | An Isolation Forest on 30-minute user windows adds 10 points as a *supporting* signal, only when a rule already fired |
| 5. Explain | Each incident gets a headline, evidence per rule, MITRE ATT&CK technique and recommended actions |
| 6. Investigate | Dashboard with an entity graph (Cytoscape), threat trend, supporting log rows, triage status, CSV and Excel export |

### The four rules

| Rule | Looks for | Points | MITRE |
|---|---|---|---|
| Failed-login burst | 20+ failures in 5 minutes (+10 if a success follows) | 35 / 45 | T1110 Brute Force |
| Moving across many computers | 8+ computers in 15 minutes and 3x the user's usual | 30 | T1021 Remote Services |
| Off-hours activity | 5+ night logins in 30 minutes and 1.5x the user's usual | 20 | T1078 Valid Accounts |
| Shared device | 20+ different users on one computer in 60 minutes | 25 | T1078 Valid Accounts |

Every threshold is a plain constant at the top of its rule file, so a reviewer can read and change it.

## Sign-in

Copy `.env.example` to `.env`, type a password for the `admin` and `viewer` accounts, and restart. The dashboard then shows a sign-in page. Admin can upload files and change incident status; viewer is read-only. If no password is set, sign-in is switched off. After five wrong tries from one address the login pauses for a minute. Passwords are read from the environment and are never stored in the code or the repository.

## Architecture

![Architecture](docs/architecture.png)

Logs are validated, scored by four rules plus an Isolation Forest, merged into incidents with a risk score and MITRE mapping, and shown in the dashboard. Neo4j holds the login graph and PostgreSQL feeds the Excel report. The one-command Docker image runs the pipeline and dashboard without Neo4j or PostgreSQL.

## Results (honest version)

Evaluated on synthetic data with injected attacks (300,740 login events, 300 users, 150 computers, 7 days, 32 attacks of four types).

| | Result |
|---|---|
| Attacks with an incident (seed 42) | 32 of 32, and no incidents on untouched entities |
| Held-out datasets (3 new seeds, settings unchanged) | 96 of 96 attacks caught, 2 false alarms |
| Rules, per 30-minute user window | precision 0.97, recall 0.82, F1 0.89 |
| Isolation Forest alone | precision 0.04, recall 0.60, AUC 0.986 |
| Rules vs forest on off-hours attacks | 10/10 vs 4/10 |

Things worth knowing:
- The attacks are **injected by my own generator**, so these numbers show the detectors work on the patterns they were designed for, not how they would perform in a real company.
- The held-out test caught a real problem: the lateral-movement threshold (12) was tuned too tightly to one dataset and missed attackers on new seeds. Lowering it to 8 fixed that with no new false alarms.
- The forest has high ranking quality (AUC 0.986) but low precision as a standalone detector, which is why it is used only as a supporting signal.
- A 1.4-hour sample of the real LANL authentication data produced no shared-device alerts; the other rules have not been reported on real data yet.

## Run it without Docker

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

python generate_logs.py --seed 42 --out data/synthetic
python backend/ingest.py --input data/synthetic/auth_sample.csv --outdir data/synthetic_clean
python backend/explain.py --csv data/synthetic_clean/auth_clean.csv --ml
uvicorn api:app --app-dir backend --port 8000
```

Dashboard: <http://localhost:8000/dashboard/> - API docs: <http://localhost:8000/docs>

Useful commands:

```
python backend/risk_score.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv --ml
python backend/evaluate.py     --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
python backend/robustness.py --seeds 7 99 123
python backend/reports.py      --csv data/synthetic_clean/auth_clean.csv     # Excel report
python -m pytest tests -q
```

## Tech stack

Python (pandas, scikit-learn), FastAPI, Cytoscape.js dashboard, Neo4j (graph store), PostgreSQL (events, alerts, reporting views in `backend/views.sql`), openpyxl (Excel export), Docker Compose, GitHub Actions (pytest on every push).

## Project layout

```
backend/     ingest, four rules, risk_score, ml_anomaly, explain, evaluate, robustness, api, pipeline, reports
dashboard/   single-file dashboard served by the API
tests/       pytest suite (130+ tests)
generate_logs.py   synthetic data with labelled attacks
```

## Data

- **Synthetic**: made by `generate_logs.py` in the format of the LANL "Comprehensive, Multi-Source Cyber-Security Events" authentication data, with labelled attacks in `attacks.csv`.
- **Real sample**: the public LANL dataset (not included; it is several GB). Place it under `data/` (git-ignored).

## Limitations and next steps

- Thresholds were tuned on synthetic data; real logs need re-tuning and, ideally, labelled incidents.
- Off-hours depends on the log's clock offset, which is unknown for the real LANL data.
- Sign-in has two roles (admin, viewer) from environment settings; there is no user-management page, so run it locally or behind your own proxy.
- Possible next steps: streaming ingestion, per-user adaptive thresholds, a React front end, analyst feedback to tune scores.

Built By:

Erika Binu
