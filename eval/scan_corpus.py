"""Static scans of the corpus: osv-scanner baseline, `reachscan` with prod and test entries, and the E6 ablations.

    python eval/scan_corpus.py [OWNER/NAME ...]        # default: every accepted repo in corpus/repos.json

For each repository one JSON file data/scan/<id>.json is written (resumable).  It holds the labelled alerts of both
entry modes, the label of every alert under each ablation configuration, per-phase seconds with the load average, and
the osv-scanner baseline (raw output in results/raw/osv-scanner/<id>.json, three timed runs).
The call graph of each mode is built once; ablations relabel the same graph (weak edges, hazard rule) or change the
symbol set before labelling (symbols, tiers), exactly the switches of SPEC 7 / E6.
"""
from __future__ import annotations

import copy
import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

import run_osv_scanner  # noqa: E402
from truth import Truth, dependency_functions  # noqa: E402
from reachscan import report as rep  # noqa: E402
from reachscan.fixes import Fixes  # noqa: E402
from reachscan.inventory import read_inventory  # noqa: E402
from reachscan.label import installed, label_alerts  # noqa: E402
from reachscan.osv import Osv  # noqa: E402
from reachscan.sources import Sources  # noqa: E402

CACHE = ROOT / "data" / "cache"
OUT = ROOT / "data" / "scan"
JOBS = 3

# name -> (weak, hazards, symbols, tiers); the first is the method as shipped
CONFIGS = {
    "default": ("unknown", "default", "loose", "all"),
    "weak=reachable": ("reachable", "default", "loose", "all"),
    "weak=dropped": ("dropped", "default", "loose", "all"),
    "hazards=off": ("unknown", "off", "loose", "all"),
    "hazards=strict": ("unknown", "strict", "loose", "all"),
    "hazards=imported-only": ("unknown", "imported-only", "loose", "all"),
    "hazards=direct-only": ("unknown", "direct-only", "loose", "all"),
    "symbols=verified-only": ("unknown", "default", "verified", "all"),
    "symbols=no-module-kind": ("unknown", "default", "nomodule", "all"),
    "symbols=drop-broad-fixes": ("unknown", "default", "nobroad", "all"),
    "tiers=T1": ("unknown", "default", "loose", "T1"),
    "tiers=T1+T2": ("unknown", "default", "loose", "T1+T2"),
}


def key(a: dict) -> str:
    return f"{a['package']}=={a['version']}:{a['id']}"


def with_symbols(alerts: list[dict], symbols: str, tiers: str) -> list[dict]:
    """Copy of the unlabelled alerts with the symbol set of one E6 configuration (an emptied set = unmapped alert)."""
    out = copy.deepcopy(alerts)
    for a in out:
        t = a["mapping"]["tier"]
        drop = ((tiers == "T1" and t != "T1") or (tiers == "T1+T2" and t == "T3")) and bool(a["symbols"])
        if symbols == "verified":
            a["symbols"] = [s for s in a["symbols"] if s["kind"] == "function" and s["confidence"] == "verified"]
        elif symbols == "nomodule":
            a["symbols"] = [s for s in a["symbols"] if s["kind"] != "module"]
        elif symbols == "nobroad" and a["mapping"]["broad_fix"]:
            a["symbols"] = []
        if drop:
            a["symbols"] = []
    return out


def scan_repo(entry: dict) -> dict:
    id_ = entry["full_name"].replace("/", "__")
    out_file = OUT / f"{id_}.json"
    if out_file.exists():
        return json.loads(out_file.read_text())
    root = ROOT / "data" / "corpus" / "checkout" / id_ / Path(entry["lockfile"]).parent
    lock = ROOT / "data" / "corpus" / "checkout" / id_ / entry["lockfile"]
    res: dict = {"full_name": entry["full_name"], "lock": entry["lockfile"], "format": entry["format"], "modes": {}}

    # ---- baseline: osv-scanner on the very same lockfile, median of 3 (cores 5-7, load recorded)
    runs = []
    for i in range(3):
        doc, secs, load = run_osv_scanner.run(lock)
        runs.append({"seconds": round(secs, 2), "load": round(load, 1)})
    (ROOT / "results" / "raw" / "osv-scanner").mkdir(parents=True, exist_ok=True)
    (ROOT / "results" / "raw" / "osv-scanner" / f"{id_}.json").write_text(json.dumps(doc))
    res["osv_scanner"] = {"runs": runs, "median_s": statistics.median(r["seconds"] for r in runs),
                          "alert_groups": [{"name": n, "version": v, "ids": sorted(ids)}
                                           for n, v, ids in sorted(run_osv_scanner.alert_units(doc)[1], key=lambda t: (t[0], t[1], sorted(t[2])))],
                          "pins": sorted(f"{n}=={v}" for n, v in run_osv_scanner.alert_units(doc)[0])}

    # ---- reachscan
    inv = read_inventory([lock], root)
    res["inventory"] = {"packages": [p.to_dict() for p in inv.packages], "skipped": [s.to_dict() for s in inv.skipped]}
    osv = Osv(CACHE)
    fixes, sources = Fixes(CACHE), Sources(CACHE)
    load0 = os.getloadavg()[0]
    t0 = time.perf_counter()
    alerts0, secs_collect = rep.collect(inv, osv, fixes, sources, JOBS)
    res["collect"] = {"seconds": {k: round(v, 2) for k, v in secs_collect.items()}, "wall_s": round(time.perf_counter() - t0, 2),
                      "load_start": round(load0, 1), "load_end": round(os.getloadavg()[0], 1),
                      "http_requests": osv.http_requests + sources.http_requests}
    res["alerts_unlabelled"] = len(alerts0)
    for mode in ("prod", "tests"):
        alerts = copy.deepcopy(alerts0)
        keep: dict = {}
        load0 = os.getloadavg()[0]
        t0 = time.perf_counter()
        entries, gstats, secs = rep.analyse(root, inv, alerts, sources, mode, None, JOBS, keep=keep)
        wall = time.perf_counter() - t0
        variants = {}
        for name, (weak, haz, symbols, tiers) in CONFIGS.items():
            if name == "default":
                lab = alerts
            else:
                lab = with_symbols(alerts0, symbols, tiers)
                label_alerts(lab, inv, keep["prog"], keep["cg"], keep["unavailable"], weak, haz)
            variants[name] = [[key(a), a["label"], a["basis"]] for a in lab]
        res["modes"][mode] = {"entries": {k: entries[k] for k in ("mode", "count")}, "seconds": {k: round(v, 2) for k, v in secs.items()},
                              "wall_s": round(wall, 2), "load_start": round(load0, 1), "load_end": round(os.getloadavg()[0], 1),
                              "graph": {k: v for k, v in gstats.items() if k != "unavailable"}, "unavailable": gstats.get("unavailable", {}),
                              "alerts": alerts, "variants": variants}
        if mode == "tests" and (ROOT / "data" / "gt" / id_ / "executed.json.gz").exists():
            live = [(p.name, p.version) for p in inv.packages if installed(p.markers)]
            res["dependency_functions"] = dependency_functions(Truth(id_), live, keep["cg"])
        keep.clear()
        print(f"  {entry['full_name']} {mode}: entries={entries['count']} wall={wall:.1f}s graph={gstats.get('nodes')} nodes", flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(res))
    return res


def main(names: list[str], follow: bool = False) -> None:
    """follow: keep scanning newly accepted repositories while eval/run_corpus.py is still walking the pool."""
    import subprocess
    attempted: set[str] = set()
    while True:
        rows = json.loads((ROOT / "corpus" / "repos.json").read_text()) if (ROOT / "corpus" / "repos.json").exists() else []
        todo = [r for r in rows if r["status"] == "accepted" and r["full_name"] not in attempted and (not names or r["full_name"] in names)]
        for r in todo:
            attempted.add(r["full_name"])
            t0 = time.perf_counter()
            try:
                scan_repo(r)
                print(f"{r['full_name']}: done in {time.perf_counter() - t0:.0f}s (load {os.getloadavg()[0]:.0f})", flush=True)
            except Exception as e:      # one repository must not stop the others; the failure is a result
                import traceback
                traceback.print_exc()
                OUT.mkdir(parents=True, exist_ok=True)
                (OUT / f"{r['full_name'].replace('/', '__')}.error.txt").write_text(f"{type(e).__name__}: {e}")
        if not follow:
            return
        if not todo:
            if subprocess.run(["pgrep", "-f", "[r]un_corpus.py"], capture_output=True).returncode != 0:
                return
            time.sleep(30)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--follow"]
    main(args, "--follow" in sys.argv)
