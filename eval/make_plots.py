"""Key plot (SPEC 7): results/fig_alert_reduction.png

    python eval/make_plots.py [results]

Left: one horizontal bar per repository (sorted by osv-scanner alert count), split into what reachscan suppresses
(`unreachable`, three shades by basis), what it keeps as `unknown`, and `reachable` (hatched where a test executed
the vulnerable function).  Right: alerts removed by each hazard mode (E6), with the false negatives against the test ground truth.  Data: alerts_by_repo.csv, ground_truth_alerts.csv, ablations.csv and the scan files.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
# Okabe-Ito, colour-blind safe; suppressed = blues, kept = orange (unknown) and vermillion (reachable)
C = {"no-path": "#0072B2", "package-not-imported": "#56B4E9", "not-installed": "#B8DDF2", "unknown": "#E69F00", "reachable": "#D55E00"}


def read(path: Path) -> list[dict]:
    with path.open() as f:
        return list(csv.DictReader(f))


def main(res: Path) -> None:
    rows = [r for r in read(res / "alerts_by_repo.csv") if r["repo"] != "POOLED"]
    pos = {(r["repo"], r["alert"]) for r in read(res / "ground_truth_alerts.csv") if r["ground_truth"] == "executed"}
    # per repo: reachable alerts that tests executed (needs the prod labels per alert key)
    exec_reach: dict[str, int] = {}
    for r in rows:
        f = ROOT / "data" / "scan" / (r["repo"].replace("/", "__") + ".json")
        n = 0
        if f.exists():
            for a in json.loads(f.read_text())["modes"]["prod"]["alerts"]:
                if a["label"] == "reachable" and (r["repo"], f"{a['package']}=={a['version']}:{a['id']}") in pos:
                    n += 1
        exec_reach[r["repo"]] = n
    rows = [r for r in rows if int(r["osv_scanner_alerts"] or 0) > 0]
    rows.sort(key=lambda r: int(r["osv_scanner_alerts"]))
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(15, max(6, 0.28 * len(rows) + 2)), gridspec_kw={"width_ratios": [2.2, 1]})
    for i, r in enumerate(rows):
        a = int(r["osv_scanner_alerts"])
        # shares of the osv-scanner alerts; an alert reachscan did not report counts as kept, shown inside `unknown`
        parts = [("no-path", int(r["unreach_no_path"])), ("package-not-imported", int(r["unreach_package_not_imported"])),
                 ("not-installed", int(r["unreach_not_installed"]))]
        reach, unk = int(r["reachable"]), a - sum(p[1] for p in parts) - int(r["reachable"])
        left = 0.0
        for name, n in parts + [("unknown", max(0, unk)), ("reachable", reach)]:
            w = 100 * n / a
            if n:
                bar = ax.barh(i, w, left=left, color=C[name], edgecolor="white", linewidth=0.4)
                if name == "reachable" and exec_reach[r["repo"]]:
                    ax.barh(i, 100 * exec_reach[r["repo"]] / a, left=left, color="none", hatch="///", edgecolor="black", linewidth=0)
            left += w
        ax.text(101, i, f"{a}", va="center", fontsize=7)
    ax.set_yticks(range(len(rows)), [r["repo"] for r in rows], fontsize=7)
    ax.set_xlim(0, 108)
    ax.set_xlabel("share of osv-scanner alerts (%)  [number at right = alerts]")
    ax.set_title("What reachscan does with each osv-scanner alert (production entry points)", fontsize=10, loc="left")
    handles = [plt.Rectangle((0, 0), 1, 1, color=C[k]) for k in C] + [plt.Rectangle((0, 0), 1, 1, fill=False, hatch="///")]
    ax.legend(handles, ["unreachable: no path", "unreachable: package not imported", "unreachable: not installed", "unknown (kept)", "reachable (kept)",
                        "reachable and executed by a test"], fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.06), ncol=3, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)

    # right: what the hazard rule costs.  Reduction by basis for each hazard mode (prod labels from the scan files), with the
    # share of test-executed vulnerable functions that the same configuration labels reachable (hollow) or keeps (filled) in the text
    abl = {r["config"]: r for r in read(res / "ablations.csv")}
    modes = ["hazards=strict", "default", "hazards=direct-only", "hazards=imported-only", "hazards=off"]
    shares = {m: {"no-path": 0, "package-not-imported": 0, "not-installed": 0} for m in modes}
    total = 0
    for f in (ROOT / "data" / "scan").glob("*.json"):
        d = json.loads(f.read_text())
        total += len(d["modes"]["prod"]["variants"]["default"])
        for m in modes:
            for _k, lab, basis in d["modes"]["prod"]["variants"][m]:
                if lab == "unreachable":
                    shares[m][basis] += 1
    for i, m in enumerate(modes):
        left = 0.0
        for basis in ("not-installed", "package-not-imported", "no-path"):
            w = 100 * shares[m][basis] / total
            bx.barh(i, w, left=left, color=C[basis], edgecolor="white", linewidth=0.4)
            left += w
        r = abl[m]
        bx.text(left + 1, i, f"X={100 * float(r['reduction_X']):.1f}%  FN={r['false_negatives']}/{r['Z']}  reachable-only {r['Y_strict']}/{r['Z']}", va="center", fontsize=7)
    bx.set_yticks(range(len(modes)), ["strict (any hazard)", "default (as shipped)", "direct-only", "imported-only", "off"], fontsize=8)
    bx.set_xlim(0, 100)
    bx.set_xlabel("alerts removed (% of osv-scanner alerts), by basis")
    bx.set_title("Cost of the hazard rule (E6)", fontsize=10, loc="left")
    bx.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(res / "fig_alert_reduction.png", dpi=130)
    print("wrote", res / "fig_alert_reduction.png")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results")
