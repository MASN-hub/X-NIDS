"""Cross-day drift experiment for XNIDS (stdlib-light: pandas, numpy, scikit-learn).

Question: the cross-day test showed 10.55% false alarms on DDoS (train Tuesday -> test Monday), almost all on
ports 443/80. Is the model leaning on the destination port (or other day-specific fields) as a shortcut?

For each attack (DDoS, PortScan) and each feature set we measure attack recall and the false-positive rate on
benign traffic from a day the model never saw. Two protocols:
  * pair   : train benign = one day, test benign = another day (the original test, Tue->Mon and Mon->Tue)
  * lodo   : leave-one-day-out, train benign = the other three days, test benign = the held-out day

Run from the project root:  python tools/drift_experiment.py   -> reports/drift_experiment.json / .csv
"""
import json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

SEED, TREES, PAIR_CAP, LODO_CAP = 42, 100, 100_000, 50_000
DATA = Path("data")
OUT = Path("reports")
FILES = {
    "Monday": "Monday-WorkingHours", "Tuesday": "Tuesday-WorkingHours", "Wednesday": "Wednesday-workingHours",
    "Fri-AM": "Friday-WorkingHours-Morning", "DDoS": "Friday-WorkingHours-Afternoon-DDos",
    "PortScan": "Friday-WorkingHours-Afternoon-PortScan",
}
BENIGN_DAYS = ["Monday", "Tuesday", "Wednesday", "Fri-AM"]


def load(name, keep):
    path = next(DATA.glob(FILES[name] + ".pcap_ISCX.csv"))
    df = pd.read_csv(path, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].astype(str).str.replace(r"[^\x00-\x7F]+", "-", regex=True).str.strip()
    df = df[df["Label"].isin(keep)]
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    if "Fwd Header Length.1" in df: df = df.drop(columns="Fwd Header Length.1")
    df = df[df["Flow Duration"] >= 0]
    feats = [c for c in df.columns if c != "Label"]
    df[feats] = df[feats].astype("float32")
    df = df.drop_duplicates().reset_index(drop=True)
    return df


import os, pickle
t0 = time.time()
BUDGET = float(os.environ.get("DRIFT_BUDGET_S", "1e9"))  # stop starting new jobs after this many seconds (resumable)
CACHE = Path(os.environ.get("DRIFT_CACHE", "/tmp/drift_cache.pkl"))
DONE = Path(os.environ.get("DRIFT_DONE", "reports/drift_experiment.jsonl"))
if CACHE.exists():
    benign, attacks = pickle.load(open(CACHE, "rb"))
else:
    benign = {d: load(d, ["BENIGN"]) for d in BENIGN_DAYS}
    attacks = {"DDoS": load("DDoS", ["DDoS"]), "PortScan": load("PortScan", ["PortScan"])}
    pickle.dump((benign, attacks), open(CACHE, "wb"), protocol=4)
ALL = [c for c in attacks["DDoS"].columns if c != "Label"]
print({k: len(v) for k, v in {**benign, **attacks}.items()}, f"loaded in {time.time()-t0:.0f}s", flush=True)

# Feature sets: the port, then the port plus TCP window sizes (host/OS fingerprints that differ per day)
WINDOW = [c for c in ALL if c.startswith("Init_Win_bytes")]
FEATURE_SETS = {
    "all_features": ALL,
    "no_dest_port": [c for c in ALL if c != "Destination Port"],
    "no_port_no_window": [c for c in ALL if c != "Destination Port" and c not in WINDOW],
}


def run(attack, fs_name, train_days, test_day, cap):
    feats = FEATURE_SETS[fs_name]
    atk = attacks[attack]
    atk_tr, atk_te = train_test_split(atk, test_size=0.2, random_state=SEED)
    per_day = max(1, 2 * cap // len(train_days))
    parts = [benign[d].sample(min(per_day, len(benign[d])), random_state=SEED) for d in train_days]
    ben_tr = pd.concat(parts)
    ben_te = benign[test_day].sample(min(cap, len(benign[test_day])), random_state=SEED)
    train = pd.concat([atk_tr, ben_tr])
    clf = RandomForestClassifier(n_estimators=TREES, random_state=SEED, n_jobs=-1)
    clf.fit(train[feats], train["Label"] == attack)
    pred = clf.predict(ben_te[feats])
    fp = ben_te[pred]
    top = {int(p): int(n) for p, n in fp["Destination Port"].value_counts().head(3).items()} if len(fp) else {}
    return {
        "attack": attack, "feature_set": fs_name, "protocol": "pair" if len(train_days) == 1 else "leave-one-day-out",
        "train_benign_days": "+".join(train_days), "test_benign_day": test_day,
        "attack_recall": round(float(clf.predict(atk_te[feats]).mean()), 4),
        "false_positive_rate": round(float(pred.mean()), 4), "false_positives": int(pred.sum()), "benign_tested": len(ben_te),
        "top_false_positive_ports": top,
    }


jobs = []
for attack in attacks:
    for fs in FEATURE_SETS:
        for tr, te in [("Tuesday", "Monday"), ("Monday", "Tuesday")]:
            jobs.append((attack, fs, [tr], te, PAIR_CAP))
        for te in BENIGN_DAYS:
            jobs.append((attack, fs, [d for d in BENIGN_DAYS if d != te], te, LODO_CAP))
key = lambda j: f"{j[0]}|{j[1]}|{'+'.join(j[2])}|{j[3]}"
done = {}
if DONE.exists():
    for line in DONE.read_text().splitlines():
        r = json.loads(line); done[f"{r['attack']}|{r['feature_set']}|{r['train_benign_days']}|{r['test_benign_day']}"] = r
for j in jobs:
    if key(j) in done: continue
    if time.time() - t0 > BUDGET: break
    r = run(*j); done[key(j)] = r; print(r, flush=True)
    with open(DONE, "a") as f: f.write(json.dumps(r) + "\n")
rows = [done[key(j)] for j in jobs if key(j) in done]
print(f"{len(rows)}/{len(jobs)} jobs done")
if len(rows) < len(jobs): sys.exit(0)
json.dump(rows, open(OUT / "drift_experiment.json", "w"), indent=1)
df = pd.DataFrame(rows)
df.to_csv(OUT / "drift_experiment.csv", index=False)
print(df.pivot_table(index=["attack", "protocol", "test_benign_day"], columns="feature_set", values="false_positive_rate").to_string())
print(f"done in {time.time()-t0:.0f}s")
