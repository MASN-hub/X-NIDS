# XNIDS console

A monitoring console for XNIDS. One front-end file (`console.html`) works in two modes:

| Mode | How you start it | Where alerts come from |
|---|---|---|
| **Simulated** | Double-click `console.html` | A built-in simulated network (invented hosts, attack campaigns, alerts) |
| **Live** | `python dashboard/server.py --csv live_flows.csv` | Flows from a CSV that a flow extractor keeps appending to, scored by your saved XNIDS model |

The page is identical in both modes. It checks for the server's `/api/status` when it loads and uses it if it
answers; otherwise it runs the simulation. In simulated mode the header says **Simulated network** and the
footer says nothing is connected to a real network.

## Panels

**Overview and alerts.** Header (source, time window, pause) · Key figures · Traffic and alerts over time ·
Alerts by attack type · Live alert feed (filter by tier, search, hide handled).

**Explain (alert detail).** Priority score breakdown (severity vs port criticality, and how far the alert is from
the next tier) · plain-English explanation · SHAP-style feature contributions (white bars push toward the attack,
hatched bars push away) · what the attack means · suggested next steps · warnings about likely false alarms ·
MITRE ATT&CK technique · analyst actions.

**Investigate.** Attack timeline for one source (every alert as a dot, one lane per attack type, plus an
auto-written story such as "scouting, then an access attempt") · MITRE ATT&CK view (which techniques fired; dashed
boxes are techniques this model does not cover; click one to filter the feed).

**Model insights.** F1 per attack type · model comparison · cross-day false alarms · alert tiers · data quality ·
the saved evaluation figures (confusion matrix, SHAP plots) · a plain-English glossary. These come from your real
saved results (see below), not from the simulation.

Also: Top sources · Top targets · Detector.

## Refresh the Model insights numbers

The insights section reads `dashboard/insights_data.js`, which is generated from `reports/metrics.json`. Run this
after every `python xnids.py` (for example after hyperparameter tuning) so the console shows your latest results:

```powershell
python tools/build_insights.py
```

Keep `console.html` inside the repo's `dashboard/` folder so the figures at `../reports/figures/` are found
(the server also serves them at `/figures/`). In simulated mode the alerts and their feature contributions are
simulated; in live mode the feature contributions are real SHAP values for Critical and High alerts.

## Quick start

Simulated (no install): open `dashboard/console.html` in a browser.

Live, with your real model on replayed dataset flows (tests the whole path, not your network):

```powershell
pip install pandas numpy scikit-learn joblib shap
# terminal 1: pretend to be a flow extractor
python dashboard/replay_flows.py data/Wednesday-workingHours.pcap_ISCX.csv live_flows.csv --rate 30 --fake-ips
# terminal 2: score the flows and serve the console
python dashboard/server.py --csv live_flows.csv --model models/xnids_rf_capped.joblib
```

Open http://127.0.0.1:8765. The model file is written by `xnids.py` (section 7) into `models/`. `shap` is
optional: with it, Critical and High alerts get per-alert SHAP explanations; without it, alerts show the
model's most important features instead.

## Connecting a real network

The console does not capture packets. A real deployment has three parts:

1. **Traffic source.** A mirror or SPAN port, a tap, or a capture on a machine you control.
2. **Flow extractor.** CICFlowMeter turns packets into the same flow features the model was trained on.
   Point it at a CSV, for example `live_flows.csv`. The CSV needs the 78 CICIDS2017 feature columns
   (the server fills a missing column with 0 and prints a warning) and optionally `Source IP`,
   `Destination IP`, `Source Port` and `Protocol` for the panels.
3. **This server**, run with `--csv` pointing at that file.

Things to know before pointing it at a real network:

- **Only monitor networks you own or are authorised to monitor.**
- **Expect false alarms.** The model was trained on CICIDS2017 (2017, one lab network). The cross-day
  check already shows false alarms rising on a different day, and a real network is a bigger change.
  Treat early output as something to review and tune, not as a verdict.
- **The console only displays alerts.** It does not block traffic or change anything on the network.
- **There is no login.** The server binds to 127.0.0.1 by default. Use `--host 0.0.0.0` only on a network
  you trust, or put it behind something that authenticates.
- **Timestamps are when the server scored the flow**, not the flow's capture time.
- Analyst actions (acknowledge, false positive, escalate) are appended to `reports/alert_actions.csv`.
  They are not fed back into the model.

## Event format

Both modes use the same alert object. The server wraps alerts in one tick per second:

```json
{"ticks": [{"id": 12, "t": 1793843006435, "flows": 25, "alerts": [ALERT, ...]}]}
```

```json
{
  "id": 147, "t": 1793843006435,
  "src_ip": "203.0.113.38", "src_port": "51234", "dst_ip": "10.0.1.5", "dst_host": "bastion-01",
  "dst_port": 22, "proto": "TCP",
  "predicted": "SSH-Patator", "confidence": 0.99,
  "severity": 4, "criticality": 5, "priority": 90.2, "tier": "Critical",
  "mitre": "T1110", "mitre_name": "Brute Force",
  "explanation": "Flagged as SSH-Patator (99% confidence). Main drivers: ...",
  "drivers": [{"f": "Destination Port", "v": 22, "c": 0.31}]
}
```

`dst_host` is optional (empty when you have no host inventory). `drivers` may be empty.

Endpoints: `GET /` (the console), `GET /insights_data.js`, `GET /figures/<name>.png`, `GET /api/status`, `GET /api/ticks?after=<tick id>`, `POST /api/action`
with `{"id": 147, "status": "Acknowledged"}`.

## Files

| File | Purpose |
|---|---|
| `console.html` | The whole front-end, plus the built-in simulator |
| `server.py` | Serves the console and the `/api` endpoints |
| `sources.py` | `LiveSource`: reads new CSV rows, scores them, builds alerts. Scoring rules match `xnids.py` |
| `replay_flows.py` | Replays dataset flows into a CSV to test the live path |
| `insights_data.js` | Generated by `tools/build_insights.py` from `reports/metrics.json` (Model insights section) |

If you change severity, port criticality or the priority formula in `xnids.py`, change them in
`sources.py` and in the constants at the top of the script in `console.html` as well.
