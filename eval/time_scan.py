"""Cost of the step-1 pipeline (inventory -> OSV -> fix commit -> symbols), cold and warm cache.

    python eval/time_scan.py results/timing_step1.csv tests/data/lockfiles/req_hashes tests/data/lockfiles/poetry_markers

Cold = a fresh cache directory (network: OSV, git fetches, PyPI downloads); warm = the same cache,
`--offline`, 5 repetitions (median, min, max).  Pinned to cores 5-7 by the caller (`taskset`);
the load average is read at the start and end of every measurement.
"""
from __future__ import annotations

import csv
import os
import shutil
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from reachscan import report as rep  # noqa: E402
from reachscan.fixes import Fixes  # noqa: E402
from reachscan.inventory import find_lockfiles, read_inventory  # noqa: E402
from reachscan.osv import Osv  # noqa: E402
from reachscan.sources import Sources  # noqa: E402


def one(project: Path, cache: Path, offline: bool) -> dict:
    load0 = os.getloadavg()[0]
    t0 = time.perf_counter()
    inv = read_inventory(find_lockfiles(project), project)
    t_inv = time.perf_counter() - t0
    alerts, secs = rep.collect(inv, Osv(cache, offline), Fixes(cache, offline), Sources(cache, offline), jobs=4)
    return {"inventory_s": round(t_inv, 3), "osv_s": round(secs["osv"], 3), "fixes_symbols_s": round(secs["fixes_symbols"], 3),
            "total_s": round(time.perf_counter() - t0, 3), "alerts": len(alerts),
            "with_symbols": sum(bool(a["symbols"]) for a in alerts), "load_start": round(load0, 1),
            "load_end": round(os.getloadavg()[0], 1)}


def main(out: Path, projects: list[Path]) -> None:
    rows = []
    for p in projects:
        cache = ROOT / "data" / "timing-cache" / p.name
        shutil.rmtree(cache, ignore_errors=True)
        rows.append({"project": p.name, "cache": "cold", "rep": 0, **one(p, cache, False)})
        for i in range(1, 6):
            rows.append({"project": p.name, "cache": "warm", "rep": i, **one(p, cache, True)})
        shutil.rmtree(cache, ignore_errors=True)
        w = [r["total_s"] for r in rows if r["project"] == p.name and r["cache"] == "warm"]
        print(p.name, "cold", rows[-6]["total_s"], "s; warm median", statistics.median(w), "min", min(w), "max", max(w), flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(Path(sys.argv[1]), [Path(a) for a in sys.argv[2:]])
