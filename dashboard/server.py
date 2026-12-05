"""Serve the XNIDS console and feed it live alerts.

    python dashboard/server.py --csv live_flows.csv --model models/xnids_rf_capped.joblib

Then open http://127.0.0.1:8765 . Without this server, console.html runs on its built-in simulated network.

Only the Python standard library is needed for the server itself. Scoring needs pandas, numpy, scikit-learn
and joblib. Install `shap` as well to get per-alert SHAP explanations.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
VALID_STATUS = {"New", "Acknowledged", "False positive", "Escalated"}
MAX_TICKS = 3700  # a little over an hour at one tick per second


class Hub:
    """Holds the recent ticks the console asks for."""

    def __init__(self, source, status):
        self.source, self.status_info = source, status
        self.ticks = deque(maxlen=MAX_TICKS)
        self.lock = threading.Lock()
        self.tick_id = 0
        self.alert_id = 0

    def step(self):
        flows, alerts = self.source.poll()
        with self.lock:
            for a in alerts:
                self.alert_id += 1
                a["id"] = self.alert_id
            self.tick_id += 1
            self.ticks.append({"id": self.tick_id, "t": int(time.time() * 1000), "flows": flows, "alerts": alerts})

    def since(self, after):
        with self.lock:
            return [t for t in self.ticks if t["id"] > after]


def detector_info(reports_dir: Path, model) -> dict:
    """Describe the model, using the numbers saved by xnids.py when they exist."""
    info = {"model": f"{type(model).__name__}, {getattr(model, 'n_estimators', '?')} trees", "trained_on": "CICIDS2017"}
    metrics = reports_dir / "metrics.json"
    if metrics.exists():
        try:
            m = json.loads(metrics.read_text())
            info["macro_f1"] = f"{m['experiments']['multiclass_v2_grouped_web']['macro_f1']:.3f} (deduplicated, grouped)"
            c = next(x for x in m["cross_day"] if x["attack"] == "DDoS" and x["benign_train_day"] == "Tuesday")
            info["cross_day"] = f"DDoS Tue to Mon: {c['false_positive_rate_other_day']:.2%} false alarms"
        except Exception:
            pass
    return info


FIGURE_NAME = re.compile(r"^[A-Za-z0-9_\-]+\.png$")


def make_handler(hub: Hub, actions_path: Path, reports_dir: Path):
    console = (HERE / "console.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html", "/console.html"):
                self._send(200, console, "text/html; charset=utf-8")
            elif url.path == "/insights_data.js":
                f = HERE / "insights_data.js"  # written by tools/build_insights.py
                if f.exists():
                    self._send(200, f.read_bytes(), "application/javascript; charset=utf-8")
                else:
                    self._send(404, b"")
            elif url.path.startswith("/figures/"):
                name = url.path[len("/figures/"):]
                f = reports_dir / "figures" / name
                if FIGURE_NAME.match(name) and f.is_file():
                    self._send(200, f.read_bytes(), "image/png")
                else:
                    self._send(404, b"")
            elif url.path == "/api/status":
                self._send(200, json.dumps({"mode": "live", **hub.status_info}).encode())
            elif url.path == "/api/ticks":
                try:
                    after = int(parse_qs(url.query).get("after", ["0"])[0])
                except ValueError:
                    after = 0
                self._send(200, json.dumps({"ticks": hub.since(after)}).encode())
            else:
                self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if urlparse(self.path).path != "/api/action":
                return self._send(404, b'{"error":"not found"}')
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n > 4096:
                    raise ValueError("too large")
                body = json.loads(self.rfile.read(n))
                alert_id, status = int(body["id"]), str(body["status"])
                if status not in VALID_STATUS:
                    raise ValueError("bad status")
            except Exception:
                return self._send(400, b'{"error":"bad request"}')
            new = not actions_path.exists()
            with open(actions_path, "a", newline="") as fh:
                w = csv.writer(fh)
                if new:
                    w.writerow(["logged_at", "alert_id", "status"])
                w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), alert_id, status])
            self._send(200, b'{"ok":true}')

        def log_message(self, *args):  # keep the terminal quiet
            pass

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", required=True, help="flow CSV that your flow extractor keeps appending to")
    ap.add_argument("--model", default="models/xnids_rf_capped.joblib", help="saved model from xnids.py")
    ap.add_argument("--reports", default="reports", help="folder holding metrics.json (optional)")
    ap.add_argument("--actions", default="reports/alert_actions.csv", help="where analyst actions are logged")
    ap.add_argument("--from-start", action="store_true", help="score the rows already in the CSV, not just new ones")
    ap.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to allow other machines. There is no login.")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()

    from sources import LiveSource

    source = LiveSource(args.csv, args.model, from_start=args.from_start)
    status = {"source": f"file: {Path(args.csv).name}", "detector": detector_info(Path(args.reports), source.model)}
    hub = Hub(source, status)
    Path(args.actions).parent.mkdir(parents=True, exist_ok=True)

    def worker():
        while True:
            started = time.time()
            try:
                hub.step()
            except Exception as exc:  # keep running; show what went wrong
                print("[live] error while scoring:", exc)
            time.sleep(max(0.0, 1.0 - (time.time() - started)))

    threading.Thread(target=worker, daemon=True).start()
    if args.host != "127.0.0.1":
        print("WARNING: the console has no login. Only expose it on a network you trust.")
    print(f"XNIDS console: http://{args.host}:{args.port}  (watching {args.csv})")
    ThreadingHTTPServer((args.host, args.port), make_handler(hub, Path(args.actions), Path(args.reports))).serve_forever()


if __name__ == "__main__":
    main()
