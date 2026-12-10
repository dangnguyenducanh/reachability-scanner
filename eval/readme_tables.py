"""Markdown table of the README: one row per repository and a pooled row, from results/alerts_by_repo.csv.

    python eval/readme_tables.py results/alerts_by_repo.csv results/per_repo_table.md
"""
import csv
import statistics
import sys


def main(src: str, dst: str) -> None:
    rows = list(csv.DictReader(open(src)))
    head = ["repository", "lockfile", "pins", "direct", "osv-scanner alerts", "with symbols", "reachable", "unknown",
            "unreachable (not installed / not imported / no path)", "kept %", "X %", "verifiable", "test-executed", "of those kept",
            "scan s (warm)", "load"]
    per = [r for r in rows if r["repo"] != "POOLED"]
    med = lambda k: f"{statistics.median(float(r[k]) for r in per if r[k]):.1f} (median)"
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        pooled = r["repo"] == "POOLED"
        unre = f"{r['unreachable']} ({r['unreach_not_installed']} / {r['unreach_package_not_imported']} / {r['unreach_no_path']})"
        cells = [f"**pooled**" if pooled else r["repo"], r["format"] or "", r["pins"], r["direct"], r["osv_scanner_alerts"],
                 r["mapped"], r["reachable"], r["unknown"], unre, f"{float(r['kept_pct']):.1f}",
                 f"{100 * float(r['reduction_X']):.1f}", r["verifiable"], r["dynamic_positives"], r["positives_kept"],
                 med("scan_seconds_warm") if pooled else r["scan_seconds_warm"], med("load_average") if pooled else r["load_average"]]
        out.append("| " + " | ".join(cells) + " |")
    open(dst, "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:3])
