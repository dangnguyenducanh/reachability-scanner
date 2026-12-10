"""E2 (fixture part): do `reachscan` and osv-scanner agree on which pins are vulnerable?

    python eval/parity.py tests/data/lockfiles results/parity_fixtures.csv

For every lockfile found under the given directory: inventory + OSV query by reachscan,
osv-scanner on the same file, then compare the sets of vulnerable (name, version) pins and
alert groups.  Every difference gets a cause written by hand in CAUSES below (only after the
difference was looked at), otherwise the row says `unexplained`.
"""
from __future__ import annotations

import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_osv_scanner import ROOT, alert_units, run  # noqa: E402

from reachscan.inventory import KINDS, read_inventory  # noqa: E402
from reachscan.osv import Osv  # noqa: E402

# Differences that were looked at, with the cause (lockfile relative to the fixture dir -> cause).
# Both come from deliberate choices: reachscan only reports exact pins, osv-scanner turns a lower bound into a pin.
CAUSES: dict[tuple[str, str], str] = {
    ("req_basic/requirements.txt", "diff"):
        "osv-scanner treats `urllib3>=1.26` as a pin of 1.26 and lists `numpy` with an empty version; reachscan skips unpinned requirements and prints them",
    ("req_includes/requirements.txt", "diff"):
        "`requests>=2.0` is pinned to 2.31.0 by constraints.txt (pip semantics, reachscan); osv-scanner ignores -c files and reports the lower bound 2.0",
    ("uv_sources/uv.lock", "diff"):
        "osv-scanner lists git and local workspace packages as pins (no vulnerabilities); reachscan skips them and prints them as skipped",
}


def lockfiles(base: Path) -> list[Path]:
    # one scan unit per directory: its uv.lock / poetry.lock / requirements.txt
    return sorted(p for p in base.rglob("*") if p.name in KINDS)


def main(base: Path, out: Path) -> None:
    osv = Osv(ROOT / "data")
    rows = []
    for lf in lockfiles(base):
        inv = read_inventory([lf], lf.parent)
        mine_groups = osv.alerts(inv.packages)
        mine_vuln = {(g.package, g.version) for g in mine_groups}
        mine_pins = {(p.name, p.version) for p in inv.packages}
        doc, secs, load = run(lf)
        osv_pins, osv_groups, _ = alert_units(doc)
        osv_vuln = {(n, v) for n, v, _ in osv_groups}
        only_mine, only_osv = sorted(mine_vuln - osv_vuln), sorted(osv_vuln - mine_vuln)
        rows.append({
            "lockfile": str(lf.relative_to(base)), "pins_reachscan": len(mine_pins), "pins_osv_scanner": len(osv_pins),
            "vuln_pins_reachscan": len(mine_vuln), "vuln_pins_osv_scanner": len(osv_vuln),
            "groups_reachscan": len(mine_groups), "groups_osv_scanner": len(osv_groups),
            "only_reachscan": ";".join(f"{n}=={v}" for n, v in only_mine),
            "only_osv_scanner": ";".join(f"{n}=={v}" for n, v in only_osv),
            "pins_only_reachscan": ";".join(f"{n}=={v}" for n, v in sorted(mine_pins - osv_pins)),
            "pins_only_osv_scanner": ";".join(f"{n}=={v}" for n, v in sorted(osv_pins - mine_pins)),
            "cause": CAUSES.get((str(lf.relative_to(base)), "diff"), "" if not (only_mine or only_osv or mine_pins != osv_pins) else "unexplained"),
            "osv_scanner_seconds": round(secs, 2), "load1": round(load, 1),
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        })
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print({k: r[k] for k in ("lockfile", "pins_reachscan", "pins_osv_scanner", "vuln_pins_reachscan", "vuln_pins_osv_scanner", "groups_reachscan", "groups_osv_scanner", "pins_only_reachscan", "pins_only_osv_scanner")})


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
