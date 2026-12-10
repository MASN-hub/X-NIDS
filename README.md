# XNIDS: Explainable Network Intrusion Detection

An independent-study project for my Cybersecurity major. XNIDS is a defensive network intrusion detection prototype
built on the CICIDS2017 dataset. It detects attacks with a Random Forest, **ranks alerts by risk**, **explains why each
alert fired** (SHAP and MITRE ATT&CK) and shows them in a monitoring console. It only reads and reports traffic; it never
blocks anything or changes a network.

The full write-up is in [`docs/XNIDS-Final-Report.docx`](docs/XNIDS-Final-Report.docx) and the slides are in
[`docs/XNIDS-Final-Presentation.pptx`](docs/XNIDS-Final-Presentation.pptx).

## What is included

| Part | Status |
|---|---|
| Load, audit and clean the CICIDS2017 data | Done |
| Detection models (benign vs. DDoS, and multi-class attack detection) | Done |
| Experiments: web-attack grouping, class imbalance, model comparison | Done |
| Cross-day validation and drift experiment (`tools/drift_experiment.py`) | Done |
| Alert priority score, SHAP explanations, MITRE ATT&CK mapping | Done (priority ratings are my own judgement, not validated with analysts) |
| Console (`dashboard/`): alert feed, explanations, attack timeline, model insights | Done; demo runs on simulated data, live mode tested only on replayed dataset flows |
| pcap input, adversarial testing | Not done |

## Results so far

All results come from one full run on the whole dataset (2.83 million flows). Random Forest, 100 trees, seed 42.
Macro-F1 averages the score of every class equally, so it shows weak classes that overall accuracy hides.

| Experiment | Test flows | Macro-F1 |
|---|---:|---:|
| Benign vs. DDoS | 151,039 | 0.9999 |
| 12-class, raw data | 565,562 | 0.911 |
| 12-class, duplicates removed and web attacks grouped | 499,566 | 0.979 |

![Confusion matrix](reports/figures/cm_multiclass_v2_grouped.png)

Observations:

- **Duplicates.** About 11.7% of flows are exact duplicates, mostly in a few attack types (for example 45% of
  SSH-Patator). A duplicate that lands in both the training and test set inflates the score, so they are removed
  before splitting.
- **Web attacks.** Brute Force and XSS were mostly confused with each other, not with normal traffic, because flow
  features describe traffic shape and not web request content. Grouping them into one class fixed this.
- **Different days.** A DDoS model trained on only Tuesday's normal traffic flagged about 10.6% of Monday's normal
  traffic as attacks. Scores within a single day are too optimistic. This was one test with one random seed.
  A follow-up (`python tools/drift_experiment.py`) found the cause is too little variety, not a port shortcut:
  removing the destination port left false alarms at about 10.7%, but training on normal traffic from the other
  three days cut them to 0.02%. All days are from the same lab week, so this does not prove the problem is solved.
- **Weakest class.** Bot: about 21% of Bot flows are predicted as normal traffic.
- **Imbalance handling.** Class weights and SMOTE changed macro-F1 by less than 0.001 versus a plain Random Forest
  (0.989 to 0.990 on the balanced sample), so they were not adopted.
- **Priority.** On the balanced test split the score produced 85,128 alerts (Critical 26,334, High 40,381, Medium 707,
  Low 17,706). Its ranking differs strongly from confidence alone (Spearman 0.12) and is stable across weightings (at
  least 0.98). Precision is high partly because that split is easy.

## Repository

```
xnids.py        the full pipeline as a script
xnids.ipynb     the same code as a notebook (generated from xnids.py), with saved outputs
dashboard/      the console (console.html), a small Python server, a replay tool and its own README
reports/        result tables, metrics.json and figures from the full run
tools/          build_insights.py (feeds the console), drift_experiment.py, notebook sync, synthetic data helper
docs/           final report and final presentation
```

## How to run

1. Download the CICIDS2017 CSV files ("MachineLearningCSV.zip") from the
   [dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) and put the eight CSV files in a folder named `data/`.
2. Install: `pip install -r requirements.txt`
3. Run `python xnids.py`, or open `xnids.ipynb` and Run All.

4. Open the console: after a run, `python tools/build_insights.py` refreshes its charts. Double-click
   `dashboard/console.html` for the simulated demo, or see `dashboard/README.md` for live mode (needs the trained model,
   which `xnids.py` saves to `models/`).

A full run takes about 30 minutes and used up to about 5 GB of RAM on my test machine. For a faster test, set the
environment variable `XNIDS_FAST=1` (PowerShell: `$env:XNIDS_FAST="1"`); results then go to `reports/quick/`.

## Limitations and next steps

- The data is one simulated network over one week, so results may not carry over to real networks.
- Infiltration (36 flows) and Heartbleed (11 flows) are too rare to model and are left out.
- The priority score uses judgement-based severity values and the destination port as a stand-in for how important
  a system is, because this version of the data has no IP addresses.
- The console has no login. Use it only on networks you own or are authorised to monitor.
- Next: test multi-day training on a different network and later captures, make cross-day splits the headline
  evaluation, validate the score and guidance with analysts, and accept pcap files.

## Credits

- Dataset: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection
  Dataset and Intrusion Traffic Characterization", ICISSP 2018 (Canadian Institute for Cybersecurity, University of
  New Brunswick).

