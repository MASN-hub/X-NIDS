"""Pretend to be a flow extractor: append flows from a CICIDS2017 CSV to a "live" CSV at a steady rate.

    python dashboard/replay_flows.py data/Wednesday-workingHours.pcap_ISCX.csv live_flows.csv --rate 30

Run it in one terminal and `python dashboard/server.py --csv live_flows.csv` in another. This tests the live
path with the real model and real flows, but it is still a replay of the dataset, not your network.

The original CICIDS2017 CSVs have no IP addresses. --fake-ips adds invented ones so the sources and targets
panels have something to show. The addresses are random and only for the demo (attack rows use a few external
addresses, benign rows use internal ones, so the panels will look cleaner than a real network would).
"""
from __future__ import annotations

import argparse
import csv
import random
import time
from pathlib import Path

import pandas as pd

INTERNAL = [f"10.0.5.{n}" for n in range(100, 140)]
SERVERS = ["10.0.1.10", "10.0.1.11", "10.0.1.5", "10.0.2.20", "10.0.3.5"]
EXTERNAL = [f"203.0.113.{n}" for n in range(10, 40)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help="a CICIDS2017 CSV (MachineLearningCSV)")
    ap.add_argument("out", help="CSV to append to (it is overwritten at start)")
    ap.add_argument("--rate", type=float, default=30, help="flows per second")
    ap.add_argument("--max-rows", type=int, default=200_000, help="sample this many rows from the source file")
    ap.add_argument("--no-shuffle", action="store_true", help="keep the original order (attacks come in long runs)")
    ap.add_argument("--fake-ips", action="store_true", help="add invented IP columns for the demo")
    args = ap.parse_args()

    df = pd.read_csv(args.source, skipinitialspace=True, low_memory=False, encoding="cp1252")  # the dataset files are not UTF-8
    df.columns = [c.strip() for c in df.columns]
    if len(df) > args.max_rows:
        df = df.sample(args.max_rows, random_state=0)
    if not args.no_shuffle:
        df = df.sample(frac=1, random_state=1)
    labels = df["Label"].astype(str) if "Label" in df.columns else pd.Series(["?"] * len(df), index=df.index)
    df = df.drop(columns=["Label"], errors="ignore")  # a live extractor does not know the label
    if args.fake_ips:
        rng = random.Random(0)
        is_attack = (labels != "BENIGN").to_numpy()
        df.insert(0, "Source IP", [rng.choice(EXTERNAL) if a else rng.choice(INTERNAL) for a in is_attack])
        df.insert(1, "Destination IP", [rng.choice(SERVERS) for _ in range(len(df))])

    out = Path(args.out)
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(df.columns)
    print(f"Replaying {len(df):,} flows into {out} at about {args.rate:g} per second. Ctrl+C to stop.")

    per_batch = max(1, round(args.rate))
    rows = df.itertuples(index=False, name=None)
    try:
        while True:
            started = time.time()
            batch = [r for _, r in zip(range(per_batch), rows)]
            if not batch:
                print("Reached the end of the source file.")
                break
            with open(out, "a", newline="") as fh:
                csv.writer(fh).writerows(batch)
            time.sleep(max(0.0, 1.0 - (time.time() - started)))
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
