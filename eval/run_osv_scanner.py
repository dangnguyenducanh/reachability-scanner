"""Run the baseline osv-scanner on one lockfile and return its parsed JSON.

    python eval/run_osv_scanner.py LOCKFILE [OUT.json]

Flags (confirmed against v2.7.1 `--help`): `scan source --no-resolve --format json --all-packages
--lockfile <path>`.  Exit code 1 means "vulnerabilities found", not failure.  JSON goes to stdout,
progress to stderr.  Timing is wall seconds of the whole process, pinned to cores 5-7.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "data" / "bin" / "osv-scanner"


def run(lockfile: Path) -> tuple[dict, float, float]:
    """-> (json, seconds, load average at start)"""
    load = os.getloadavg()[0]
    t0 = time.perf_counter()
    p = subprocess.run(
        ["taskset", "-c", "5-7", str(BIN), "scan", "source", "--no-resolve", "--format", "json",
         "--all-packages", "--lockfile", str(lockfile)],
        capture_output=True, text=True, timeout=600, env={**os.environ, "CUDA_VISIBLE_DEVICES": ""})
    secs = time.perf_counter() - t0
    if p.returncode not in (0, 1):
        raise RuntimeError(f"osv-scanner failed ({p.returncode}) on {lockfile}: {p.stderr[-500:]}")
    return json.loads(p.stdout or '{"results": []}'), secs, load


def alert_units(doc: dict) -> tuple[set[tuple[str, str]], set[tuple[str, str, frozenset]], int]:
    """-> (all pins, vulnerable (name, version) pins, alert groups as (name, version, frozenset(aliases)))"""
    pins, groups = set(), set()
    n_pkgs = 0
    for res in doc.get("results", []):
        for p in res.get("packages", []):
            pkg = p["package"]
            name = pkg["name"].lower().replace("_", "-").replace(".", "-")
            pins.add((name, pkg["version"]))
            n_pkgs += 1
            for g in p.get("groups", []):
                groups.add((name, pkg["version"], frozenset(g["aliases"] + g["ids"])))
    return pins, groups, n_pkgs


if __name__ == "__main__":
    doc, secs, load = run(Path(sys.argv[1]))
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(json.dumps(doc))
    pins, groups, _ = alert_units(doc)
    print(f"{len(pins)} pins, {len(groups)} alert groups, {secs:.2f}s, load {load:.1f}")
