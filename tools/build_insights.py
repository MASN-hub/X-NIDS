"""Turn the saved evaluation (reports/metrics.json) into dashboard/insights_data.js.

    python tools/build_insights.py

Run it after `python xnids.py` so the console's Model insights section shows your latest numbers.
Only the Python standard library is needed. The console loads the output with a plain <script> tag,
so it also works when console.html is opened straight from disk.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
OUT = ROOT / "dashboard" / "insights_data.js"


def main():
    metrics_path = REPORTS / "metrics.json"
    if not metrics_path.exists():
        raise SystemExit(f"{metrics_path} not found. Run `python xnids.py` first.")
    m = json.loads(metrics_path.read_text(encoding="utf-8"))
    figures = sorted(p.name for p in (REPORTS / "figures").glob("*.png")) if (REPORTS / "figures").exists() else []
    data = {
        "generated": time.strftime("%Y-%m-%d %H:%M"),
        "experiments": m.get("experiments", {}),
        "cross_day": m.get("cross_day", []),
        "prioritisation": m.get("prioritisation", {}),
        "data_quality": m.get("data_quality", {}),
        "figures": figures,
    }
    OUT.write_text("window.XNIDS_INSIGHTS = " + json.dumps(data, indent=1) + ";\n", encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(figures)} figures, {len(data['experiments'])} experiments)")


if __name__ == "__main__":
    main()
