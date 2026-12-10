"""Cost and labels of a full `reachscan scan` (step 1 pipeline + call graph + labels), cold and warm cache.

    python eval/time_reach.py results/timing_step2.csv results/scan_labels_step2.csv data/scan-repos/healthchecks ...

Cold = fresh cache directory (network: OSV, git fetches, PyPI downloads); warm = same cache, `--offline`,
3 repetitions (median, min, max).  Phase seconds come from the report's own `stats.seconds`.  Pinned to
cores 5-7 by the caller (`taskset`); the load average is read before and after each run.
"""
from __future__ import annotations

import collections
import csv
import json
import os
import shutil
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from reachscan import cli  # noqa: E402


def run(project: Path, cache: Path, offline: bool, out: Path) -> dict:
    load0 = os.getloadavg()[0]
    t0 = time.perf_counter()
    argv = ["scan", str(project), "--format", "json", "--output", str(out), "--cache-dir", str(cache), "--jobs", "4"]
    code = cli.main(argv + (["--offline"] if offline else []))
    wall = time.perf_counter() - t0
    rep = json.loads(out.read_text())
    sec = rep["stats"]["seconds"]
    return {"exit": code, "wall_s": round(wall, 2), **{f"{k}_s": v for k, v in sec.items() if k != "total"},
            "load_start": round(load0, 1), "load_end": round(os.getloadavg()[0], 1), "_report": rep}


def main(out_t: Path, out_l: Path, projects: list[Path]) -> None:
    rows, labels = [], []
    work = ROOT / "data" / "scan-out"
    work.mkdir(parents=True, exist_ok=True)
    for p in projects:
        cache = ROOT / "data" / "timing-cache" / p.name
        shutil.rmtree(cache, ignore_errors=True)
        rep_file = work / f"{p.name}.json"
        for label, offline, n in (("cold", False, 1), ("warm", True, 3)):
            for i in range(n):
                r = run(p, cache, offline, rep_file)
                rep = r.pop("_report")
                rows.append({"project": p.name, "cache": label, "rep": i, **r})
                print(rows[-1], flush=True)
        c = collections.Counter(a["label"] for a in rep["alerts"])
        g = rep["stats"].get("graph", {})
        labels.append({"project": p.name, "pins": len(rep["inventory"]["packages"]), "alerts": len(rep["alerts"]),
                       "reachable": c["reachable"], "unknown": c["unknown"], "unreachable": c["unreachable"],
                       "not_applicable": c["not_applicable"], "entries_mode": rep["entries"]["mode"],
                       "entries": rep["entries"]["count"], "nodes": g.get("nodes"), "edges": g.get("edges"),
                       "with_symbols": sum(bool(a["symbols"]) for a in rep["alerts"])})
        print(labels[-1], flush=True)
        shutil.rmtree(cache, ignore_errors=True)       # disk budget: the cache is only needed for the warm runs
        w = [r["wall_s"] for r in rows if r["project"] == p.name and r["cache"] == "warm"]
        print(f"{p.name}: warm median {statistics.median(w):.2f}s (min {min(w):.2f}, max {max(w):.2f})", flush=True)
    for path, data in ((out_t, rows), (out_l, labels)):
        keys = list(dict.fromkeys(k for r in data for k in r))
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(data)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), [Path(a) for a in sys.argv[3:]])
