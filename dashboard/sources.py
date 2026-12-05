"""Where the console's alerts come from.

The console (console.html) only knows one event format, described in README.md. This file turns
network flows into that format using the saved XNIDS model.

    LiveSource   tails a CSV that a flow extractor (CICFlowMeter, or replay_flows.py) keeps appending to,
                 scores every new flow with the saved model, and returns the alerts.

The scoring rules (severity, port criticality, priority formula, tiers) are copied from xnids.py.
Keep the two in sync if you change either.
"""
from __future__ import annotations

import csv
import time
from pathlib import Path

import numpy as np
import pandas as pd

# ---- scoring rules, same as xnids.py -----------------------------------------------------------------------
SEVERITY = {
    "DDoS": 5, "Bot": 5, "DoS Hulk": 4, "DoS GoldenEye": 4, "SSH-Patator": 4, "Web Attack": 4,
    "DoS slowloris": 3, "DoS Slowhttptest": 3, "FTP-Patator": 3, "PortScan": 2,
}
PORT_CRITICALITY = {
    22: 5, 3389: 5, 445: 5, 389: 5, 88: 5, 3306: 5, 1433: 5, 5432: 5, 1521: 5, 139: 4, 23: 4, 443: 4, 53: 4,
    21: 3, 80: 3, 8080: 3, 25: 3, 110: 3, 143: 3, 123: 2, 137: 2, 138: 2, 67: 2, 68: 2,
}
W_SEVERITY, W_CRITICALITY = 0.6, 0.4
TIERS = [(80, "Critical"), (60, "High"), (40, "Medium"), (0, "Low")]

# MITRE ATT&CK technique for each attack class the model can predict
MITRE = {
    "DDoS": ("T1498", "Network Denial of Service"),
    "DoS Hulk": ("T1499", "Endpoint Denial of Service"),
    "DoS GoldenEye": ("T1499", "Endpoint Denial of Service"),
    "DoS slowloris": ("T1499", "Endpoint Denial of Service"),
    "DoS Slowhttptest": ("T1499", "Endpoint Denial of Service"),
    "PortScan": ("T1046", "Network Service Discovery"),
    "SSH-Patator": ("T1110", "Brute Force"),
    "FTP-Patator": ("T1110", "Brute Force"),
    "Web Attack": ("T1190", "Exploit Public-Facing Application"),
    "Bot": ("T1071", "Application Layer Protocol (C2)"),
}


def priority_score(confidence, severity, criticality):
    return 100 * confidence * (W_SEVERITY * severity / 5 + W_CRITICALITY * criticality / 5)


def tier_of(score):
    return next(name for cutoff, name in TIERS if score >= cutoff)


# ---- column names ------------------------------------------------------------------------------------------
# Metadata columns that flow extractors write next to the features. All optional.
META_ALIASES = {
    "src_ip": ["Source IP", "Src IP"],
    "src_port": ["Source Port", "Src Port"],
    "dst_ip": ["Destination IP", "Dst IP"],
    "proto": ["Protocol"],
}


class LiveSource:
    """Tail a flow CSV and score the new rows. Call poll() about once a second."""

    def __init__(self, csv_path, model_path, from_start=False, max_explain_per_poll=3, max_rows_per_poll=5000):
        import joblib

        self.csv_path = Path(csv_path)
        self.model = joblib.load(model_path)
        self.features = list(getattr(self.model, "feature_names_in_", []))
        if not self.features:
            raise SystemExit("The model has no feature_names_in_. Train it on a DataFrame (xnids.py does) and save it again.")
        self.classes = [str(c) for c in self.model.classes_]
        self.max_explain = max_explain_per_poll
        self.max_rows = max_rows_per_poll
        self.header = None
        self.offset = 0
        self.from_start = from_start
        self.warned = set()
        self._explainer = None
        self._shap_failed = False
        top = np.argsort(-self.model.feature_importances_)[:3] if hasattr(self.model, "feature_importances_") else []
        self.global_top = [self.features[i] for i in top]

    # -- reading the file -----------------------------------------------------------------------------------
    def _read_new_rows(self):
        if not self.csv_path.exists():
            return []
        with open(self.csv_path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            if self.header is not None and size < self.offset:  # file was replaced or truncated
                self.header, self.offset = None, 0
            if self.header is None:
                fh.seek(0)
                first = fh.readline()
                if not first.endswith(b"\n"):
                    return []  # header not completely written yet
                self.header = [h.strip() for h in next(csv.reader([first.decode("utf-8", errors="replace")]))]
                self.offset = len(first) if self.from_start else size
                if not self.from_start:
                    return []
            fh.seek(self.offset)
            chunk = fh.read()
        end = chunk.rfind(b"\n")
        if end < 0:
            return []  # only a partial line so far
        lines = chunk[: end + 1].splitlines(keepends=True)[: self.max_rows]
        self.offset += sum(len(line) for line in lines)
        text = b"".join(lines).decode("utf-8", errors="replace")
        return [r for r in csv.reader(text.splitlines()) if len(r) == len(self.header)]

    # -- scoring --------------------------------------------------------------------------------------------
    def _frame(self, rows):
        return pd.DataFrame(rows, columns=self.header)

    def _features(self, df):
        X = pd.DataFrame(index=df.index)
        for f in self.features:
            if f in df.columns:
                X[f] = pd.to_numeric(df[f], errors="coerce")
            elif f.endswith(".1") and f[:-2] in df.columns:  # duplicate column from the original dataset
                X[f] = pd.to_numeric(df[f[:-2]], errors="coerce")
            else:
                if f not in self.warned:
                    print(f"[live] feature column missing in the CSV, using 0: {f}")
                    self.warned.add(f)
                X[f] = 0.0
        X = X.replace([np.inf, -np.inf], np.nan)
        bad = int(X.isna().any(axis=1).sum())
        if bad and "nan" not in self.warned:
            print(f"[live] {bad} flows had missing or infinite values; they are scored with those values set to 0")
            self.warned.add("nan")
        return X.fillna(0.0).astype("float32")

    def _meta(self, df, i, key):
        for name in META_ALIASES[key]:
            if name in df.columns:
                return str(df[name].iloc[i]).strip()
        return ""

    def _explain(self, X_row, label, confidence, allow_shap):
        """One sentence plus the top drivers. Uses SHAP when installed, otherwise global feature importance."""
        drivers = []
        if allow_shap and not self._shap_failed:
            try:
                import shap

                if self._explainer is None:
                    self._explainer = shap.TreeExplainer(self.model)
                sv = self._explainer.shap_values(X_row, check_additivity=False)
                ci = self.classes.index(label)
                vals = sv[ci][0] if isinstance(sv, list) else (sv[0, :, ci] if np.ndim(sv) == 3 else sv[0])
                for j in np.argsort(-np.abs(vals))[:3]:
                    drivers.append({"f": self.features[j], "v": float(f"{X_row.iloc[0, j]:.4g}"), "c": round(float(vals[j]), 4)})
            except Exception as exc:  # explanations must never stop detection
                self._shap_failed = True
                print("[live] SHAP explanations disabled:", exc)
                drivers = []
        if drivers:
            parts = [f"{d['f']} = {d['v']} ({'raises' if d['c'] > 0 else 'lowers'} {label} likelihood)" for d in drivers]
            return f"Flagged as {label} ({confidence:.0%} confidence). Main drivers: " + "; ".join(parts) + ".", drivers
        keys = [f for f in self.global_top if f in X_row.columns]
        parts = [f"{f} = {X_row.iloc[0][f]:.4g}" for f in keys]
        note = "Key model features for this flow: " + "; ".join(parts) + "." if parts else ""
        return f"Flagged as {label} ({confidence:.0%} confidence). Per-alert SHAP explanation not available (install shap). {note}".strip(), []

    def poll(self):
        """Return (flows_scored, alerts). Alerts use the event format in README.md (without 'id')."""
        rows = self._read_new_rows()
        if not rows:
            return 0, []
        df = self._frame(rows)
        X = self._features(df)
        proba = self.model.predict_proba(X)
        idx = proba.argmax(axis=1)
        now = int(time.time() * 1000)
        alerts, explained = [], 0
        for i in np.flatnonzero(np.array(self.classes)[idx] != "BENIGN"):
            label, conf = self.classes[idx[i]], float(proba[i, idx[i]])
            port = int(float(X["Destination Port"].iloc[i])) if "Destination Port" in X.columns else 0
            sev = SEVERITY.get(label, 3)
            crit = PORT_CRITICALITY.get(port, 1)
            pr = round(priority_score(conf, sev, crit), 1)
            tier = tier_of(pr)
            allow = tier in ("Critical", "High") and explained < self.max_explain
            text, drivers = self._explain(X.iloc[[i]], label, conf, allow)
            explained += int(allow)
            mitre = MITRE.get(label, ("", ""))
            alerts.append({
                "t": now, "src_ip": self._meta(df, i, "src_ip") or "unknown", "src_port": self._meta(df, i, "src_port"),
                "dst_ip": self._meta(df, i, "dst_ip") or "unknown", "dst_host": "", "dst_port": port,
                "proto": self._meta(df, i, "proto"), "predicted": label, "confidence": round(conf, 3),
                "severity": sev, "criticality": crit, "priority": pr, "tier": tier,
                "mitre": mitre[0], "mitre_name": mitre[1], "explanation": text, "drivers": drivers,
            })
        return len(df), alerts
