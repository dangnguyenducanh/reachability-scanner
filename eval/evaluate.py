"""Join scans, the osv-scanner baseline and the dynamic ground truth into the result files of SPEC 6 and 7.

    python eval/evaluate.py [--out results] [--tag ""]

Inputs  : corpus/repos.json, data/scan/<id>.json (eval/scan_corpus.py), data/gt/<id>/executed.json.gz (eval/ground_truth.py),
          the unpacked wheels in data/cache/pkgsrc.
Outputs : parity.csv (E2), alerts_by_repo.csv + summary.json (E3), soundness.csv + confusion.csv + ground_truth_alerts.csv +
          false_negatives.csv (E4), ablations.csv (E6), timing.csv (E7), mapping_coverage_corpus.csv (E1 on the corpus).

Definitions (SPEC 6.4).  A = osv-scanner alert groups on the pins both tools read.  K = what reachscan keeps there
(reachable, unknown, not_applicable; an osv-scanner group reachscan did not report counts as kept).  X = 1 - K/A.
V = alerts with a function symbol (verified or name-only) in an installed pin, in a repository whose tests ran.
Z = alerts of V in which a test executed a symbol.  Y = those of Z that `--entries tests` keeps (reachable or unknown).
"""
from __future__ import annotations

import ast
import collections
import csv
import json
import math
import random
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from scan_corpus import CONFIGS, with_symbols  # noqa: E402
from truth import PKGSRC, Truth, body_lines  # noqa: E402

DATA = ROOT / "data"
KEPT = ("reachable", "unknown", "not_applicable")
HARNESS = re.compile(r"^(pytest|pytest-.*|pytest_.*|pluggy|iniconfig|execnet|coverage|pytest-cov|py|exceptiongroup)$")   # the test runner, not the code under test
FN_CONFIGS = ("default", "hazards=off", "hazards=imported-only", "hazards=direct-only")   # false negatives are listed for these


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def write_csv(path: Path, rows: list[dict]) -> None:
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


# ------------------------------------------------------------------ the join
def load_all(out_tag: str = "") -> list[dict]:
    rows = json.loads((ROOT / "corpus" / "repos.json").read_text())
    res = []
    for r in rows:
        if r["status"] != "accepted":
            continue
        id_ = r["full_name"].replace("/", "__")
        f = DATA / "scan" / f"{id_}.json"
        if not f.exists():
            print(f"no scan for {r['full_name']}: skipped", file=sys.stderr)
            continue
        scan = json.loads(f.read_text())
        res.append({"repo": r, "scan": scan, "truth": Truth(id_), "id": id_})
    return res


def match_groups(mine: list[dict], osv_groups: list[dict]) -> tuple[dict[int, int], set[int]]:
    """alert index -> osv-scanner group index, joined through any shared id or alias; plus unmatched osv groups."""
    by_pin: dict[tuple[str, str], list[int]] = collections.defaultdict(list)
    for i, g in enumerate(osv_groups):
        by_pin[(g["name"], g["version"])].append(i)
    out, used = {}, set()
    for ai, a in enumerate(mine):
        ids = {a["id"], *a["aliases"]}
        for gi in by_pin.get((a["package"], a["version"]), ()):
            if gi not in used and ids & set(osv_groups[gi]["ids"]):
                out[ai] = gi
                used.add(gi)
                break
    return out, set(range(len(osv_groups))) - used


def parity_row(d: dict) -> dict:
    scan = d["scan"]
    mine = {(p["name"], p["version"]) for p in scan["inventory"]["packages"]}
    theirs = {tuple(p.split("==")) for p in scan["osv_scanner"]["pins"]}
    alerts = scan["modes"]["prod"]["alerts"]
    groups = scan["osv_scanner"]["alert_groups"]
    v_me = {(a["package"], a["version"]) for a in alerts}
    v_os = {(g["name"], g["version"]) for g in groups}
    m, unmatched = match_groups(alerts, groups)
    only_me, only_os = sorted(v_me - v_os), sorted(v_os - v_me)
    cause = []
    if only_os:
        extra = [p for p in only_os if p not in mine]
        if extra:
            cause.append(f"osv-scanner lists {len(extra)} pin(s) reachscan does not (unpinned/constraint/git/local)")
        cause += [f"{n}=={v} on both lists but groups differ" for n, v in only_os if (n, v) in mine][:3]
    if only_me:
        cause.append(f"reachscan has {len(only_me)} vulnerable pin(s) osv-scanner lacks (OSV data drift or marker pins)")
    if len(m) != len(alerts) or unmatched:
        cause.append(f"{len(alerts) - len(m)} of my groups and {len(unmatched)} of theirs unmatched")
    return {"repo": d["repo"]["full_name"], "format": d["repo"]["format"], "pins_reachscan": len(mine), "pins_osv_scanner": len(theirs),
            "vulnerable_pins_reachscan": len(v_me), "vulnerable_pins_osv_scanner": len(v_os), "vulnerable_pins_equal": v_me == v_os,
            "groups_reachscan": len(alerts), "groups_osv_scanner": len(groups), "groups_matched": len(m),
            "only_reachscan": ";".join(f"{n}=={v}" for n, v in only_me[:5]), "only_osv_scanner": ";".join(f"{n}=={v}" for n, v in only_os[:5]),
            "cause": "; ".join(cause)}


def evaluate(out: Path) -> dict:
    data = load_all()
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261210)

    # ---------------- E2 parity
    par = [parity_row(d) for d in data]
    write_csv(out / "parity.csv", par)

    # ---------------- E3 per repo (prod entries) and E4 (test entries) ground-truth join
    per_repo, gt_rows, fn_rows, conf = [], [], [], collections.Counter()
    tier_rows = collections.Counter()
    harness_total = 0        # alerts of test-runner packages left out of V and Z
    sym_exec: dict[tuple[str, str], dict] = {}            # (repo id, alert key) -> {"syms": [(sym dict, status)], ...}
    for d in data:
        scan, truth, repo = d["scan"], d["truth"], d["repo"]
        prod, tests = scan["modes"]["prod"], scan["modes"]["tests"]
        inv = {(p["name"], p["version"]): p for p in scan["inventory"]["packages"]}
        groups = scan["osv_scanner"]["alert_groups"]
        a_common = [g for g in groups if (g["name"], g["version"]) in inv]
        alerts = prod["alerts"]
        m, _unm = match_groups(alerts, a_common)
        kept_matched = sum(alerts[ai]["label"] in KEPT for ai in m)
        A = len(a_common)
        K = kept_matched + (A - len(m))              # an osv-scanner group reachscan did not report stays kept
        lab = collections.Counter(a["label"] for a in alerts)
        basis = collections.Counter(a["basis"] for a in alerts if a["label"] == "unreachable")
        for a in alerts:
            tier_rows[(a["mapping"]["tier"] or "none", a["mapping"]["unmapped_reason"] if not a["symbols"] else "symbols")] += 1

        # dynamic ground truth on the test-entry scan
        V = Z = Y = Ys = 0
        for a in tests["alerts"]:
            k = f"{a['package']}=={a['version']}:{a['id']}"
            funcs = [s for s in a["symbols"] if s["kind"] == "function"]
            pin = inv.get((a["package"], a["version"]))
            if a["label"] == "not_applicable" or not funcs or pin is None or a["basis"] == "not-installed":
                continue
            if HARNESS.match(a["package"]):          # every test run executes the runner: not evidence about the code under test
                harness_total += 1
                continue
            st = [(s, truth.symbol(a["package"], a["version"], s)) for s in a["symbols"]]
            sym_exec[(d["id"], k)] = {"syms": st}
            fstat = [t for s, t in st if s["kind"] == "function"]
            if any(t in ("no_data", "file_mismatch") for t in fstat) and not any(t == "executed" for t in fstat):
                status = "unverifiable"
            else:
                status = "executed" if "executed" in fstat else "not_executed"
            gt_rows.append({"repo": repo["full_name"], "alert": k, "symbols": ";".join(f"{s['module']}:{s['qualname']}" for s in funcs[:6]),
                            "confidence": ",".join(sorted({s["confidence"] for s in funcs})), "tier": a["mapping"]["tier"],
                            "ground_truth": status, "label_tests": a["label"], "basis_tests": a["basis"]})
            if status == "unverifiable":
                continue
            V += 1
            conf[(a["label"], status)] += 1
            if status == "executed":
                Z += 1
                Y += a["label"] in ("reachable", "unknown")
                Ys += a["label"] == "reachable"
        sec = prod["seconds"]
        per_repo.append({
            "repo": repo["full_name"], "format": repo["format"], "pins": len(inv), "direct": sum(1 for p in inv.values() if p["direct"]),
            "osv_scanner_alerts": A, "reachscan_alerts": len(alerts), "mapped": sum(bool(a["symbols"]) for a in alerts),
            "reachable": lab["reachable"], "unknown": lab["unknown"], "not_applicable": lab["not_applicable"], "unreachable": lab["unreachable"],
            "unreach_no_path": basis["no-path"], "unreach_package_not_imported": basis["package-not-imported"], "unreach_not_installed": basis["not-installed"],
            "kept": K, "kept_pct": round(100 * K / A, 1) if A else None, "reduction_X": round(1 - K / A, 4) if A else None,
            "verifiable": V, "dynamic_positives": Z, "positives_kept": Y, "positives_reachable": Ys,
            "scan_seconds_warm": round(sec.get("sources", 0) + sec.get("parse", 0) + sec.get("graph", 0) + sec.get("label", 0) + scan["collect"]["seconds"].get("fixes_symbols", 0) + scan["collect"]["seconds"].get("osv", 0), 1),
            "load_average": prod["load_start"], "tests_passed": repo["passed"], "entries_prod": prod["entries"]["count"], "entries_mode_prod": prod["entries"]["mode"]})
    write_csv(out / "alerts_by_repo.csv", per_repo)
    write_csv(out / "ground_truth_alerts.csv", gt_rows)
    write_csv(out / "confusion.csv", [{"label_tests": l, "executed": e, "count": conf[(l, e)]} for l in ("reachable", "unknown", "unreachable") for e in ("executed", "not_executed")])

    tot = {k: sum(r[k] for r in per_repo) for k in ("osv_scanner_alerts", "reachscan_alerts", "mapped", "reachable", "unknown", "not_applicable", "unreachable",
                                                    "unreach_no_path", "unreach_package_not_imported", "unreach_not_installed", "kept", "verifiable",
                                                    "dynamic_positives", "positives_kept", "positives_reachable", "pins", "direct")}
    X = 1 - tot["kept"] / tot["osv_scanner_alerts"] if tot["osv_scanner_alerts"] else float("nan")
    xs = [r["reduction_X"] for r in per_repo if r["reduction_X"] is not None]
    boots = sorted(statistics.fmean(rng.choices(xs, k=len(xs))) for _ in range(1000)) if xs else [float("nan")] * 1000
    pooled = {"repo": "POOLED", "format": "", **tot, "kept_pct": round(100 * tot["kept"] / max(1, tot["osv_scanner_alerts"]), 1), "reduction_X": round(X, 4)}
    write_csv(out / "alerts_by_repo.csv", per_repo + [pooled])

    # ---------------- soundness table
    Zt, Yt, Yst = tot["dynamic_positives"], tot["positives_kept"], tot["positives_reachable"]
    sound = [{"repo": r["repo"], "V": r["verifiable"], "Z": r["dynamic_positives"], "Y_kept": r["positives_kept"], "Y_strict_reachable": r["positives_reachable"]} for r in per_repo]
    sound.append({"repo": "POOLED", "V": tot["verifiable"], "alerts_of_test_runner_packages_left_out": harness_total, "Z": Zt, "Y_kept": Yt, "Y_strict_reachable": Yst})
    write_csv(out / "soundness.csv", sound)
    reach_V = sum(conf[("reachable", e)] for e in ("executed", "not_executed"))

    # ---------------- E6 ablations (tests mode: V, Z, Y; prod mode: kept, X)
    abl = []
    for name, (weak, haz, symbols, tiers) in CONFIGS.items():
        kept = A_tot = 0
        v = z = y = ys = vu = 0
        n_unknown_prod = 0
        for d in data:
            scan, truth = d["scan"], d["truth"]
            inv = {(p["name"], p["version"]) for p in scan["inventory"]["packages"]}
            groups = [g for g in scan["osv_scanner"]["alert_groups"] if (g["name"], g["version"]) in inv]
            prod_alerts = scan["modes"]["prod"]["alerts"]
            labels = {k: (l, b) for k, l, b in scan["modes"]["prod"]["variants"][name]}
            mine = [{**a, "label": labels[f"{a['package']}=={a['version']}:{a['id']}"][0]} for a in prod_alerts]
            m, _ = match_groups(mine, groups)
            kept += sum(mine[ai]["label"] in KEPT for ai in m) + len(groups) - len(m)
            A_tot += len(groups)
            n_unknown_prod += sum(a["label"] == "unknown" for a in mine)
            tl = {k: l for k, l, _b in scan["modes"]["tests"]["variants"][name]}
            for a in with_symbols(scan["modes"]["tests"]["alerts"], symbols, tiers):
                k = f"{a['package']}=={a['version']}:{a['id']}"
                ex = sym_exec.get((d["id"], k))
                funcs = [s for s in a["symbols"] if s["kind"] == "function"]
                if ex is None or not funcs:
                    continue
                keys = {(s["module"], s["qualname"]) for s in funcs}
                st = [t for s, t in ex["syms"] if (s["module"], s["qualname"]) in keys and s["kind"] == "function"]
                if any(t in ("no_data", "file_mismatch") for t in st) and "executed" not in st:
                    continue
                v += 1
                vu += tl[k] == "unreachable"
                if "executed" in st:
                    z += 1
                    y += tl[k] in ("reachable", "unknown")
                    ys += tl[k] == "reachable"
                    if tl[k] != "reachable" and name in FN_CONFIGS:
                        # a positive the firm-edge analysis did not call reachable: a false negative if the label is `unreachable`,
                        # otherwise a "firm miss" that a weak edge, a hazard or an unmapped import kept
                        basis_tests = {kk: b for kk, _l, b in scan["modes"]["tests"]["variants"][name]}[k]
                        fn_rows.append({"config": name, "kind": "false negative" if tl[k] == "unreachable" else "firm miss kept as unknown",
                                        "repo": d["repo"]["full_name"], "alert": k, "package": a["package"], "version": a["version"],
                                        "symbols": ";".join(f"{s['module']}:{s['qualname']}" for s, t in ex["syms"] if t == "executed"),
                                        "basis": basis_tests, "tier": a["mapping"]["tier"], "root_cause": "", "evidence": ""})
        abl.append({"config": name, "weak": weak, "hazards": haz, "symbols": symbols, "tiers": tiers, "osv_scanner_alerts": A_tot, "kept_prod": kept,
                    "unknown_prod": n_unknown_prod, "reduction_X": round(1 - kept / A_tot, 4) if A_tot else None, "V": v, "V_called_unreachable": vu, "Z": z, "Y": y, "Y_strict": ys, "false_negatives": z - y,
                    "recall_Y_over_Z": round(y / z, 4) if z else None})
    write_csv(out / "ablations.csv", abl)
    write_csv(out / "false_negatives.csv", fn_rows)

    # ---------------- function-level soundness of the call graph on the dependencies (test entries): every dependency function
    # a test executed ought to be reached; the misses are classified (sampled) by eval/classify_fn.py
    fs_rows, miss_pool = [], []
    for d in data:
        df = d["scan"].get("dependency_functions")
        if not df:
            continue
        # The test runner itself is executed by every run and is called by nobody in the project: not a call-graph miss.
        harness = {p for p in df["by_package"] if HARNESS.match(p)}
        h_exec = sum(df["by_package"][p][0] for p in harness)
        df = {**df, "executed": df["executed"] - h_exec, "reached_firm": df["reached_firm"] - sum(df["by_package"][p][1] for p in harness),
              "reached_firm_or_weak": df["reached_firm_or_weak"] - sum(df["by_package"][p][2] for p in harness),
              "missed": [m for m in df["missed"] if m[0] not in harness]}
        fs_rows.append({"repo": d["repo"]["full_name"], "executed_dependency_functions": df["executed"], "reached_firm": df["reached_firm"],
                        "reached_firm_or_weak": df["reached_firm_or_weak"], "missed": len(df["missed"]),
                        "recall_firm_or_weak": round(df["reached_firm_or_weak"] / df["executed"], 4) if df["executed"] else None,
                        "recall_firm": round(df["reached_firm"] / df["executed"], 4) if df["executed"] else None,
                        "missed_in_reached_module": sum(1 for m in df["missed"] if m[4]), "missed_module_not_reached": sum(1 for m in df["missed"] if not m[4]),
                        "files_changed_skipped": df["files_changed"], "harness_functions_excluded": h_exec})
        for name, version, mod, q, mod_reached in df["missed"]:
            miss_pool.append({"config": "function-level", "kind": "function executed by a test, not reached", "repo": d["repo"]["full_name"], "alert": "", "package": name, "version": version,
                              "symbols": f"{mod}:{q}", "basis": "no-path" if mod_reached else "module-not-imported", "tier": "", "root_cause": "", "evidence": ""})
    if fs_rows:
        tot_fs = {k: sum(r[k] for r in fs_rows) for k in ("executed_dependency_functions", "reached_firm", "reached_firm_or_weak", "missed", "missed_in_reached_module", "missed_module_not_reached", "harness_functions_excluded")}
        write_csv(out / "function_soundness.csv", fs_rows + [{"repo": "POOLED", **tot_fs, "recall_firm_or_weak": round(tot_fs["reached_firm_or_weak"] / max(1, tot_fs["executed_dependency_functions"]), 4),
                                                           "recall_firm": round(tot_fs["reached_firm"] / max(1, tot_fs["executed_dependency_functions"]), 4)}])
        sample = rng.sample(miss_pool, min(600, len(miss_pool)))
        write_csv(out / "function_misses_sample.csv", sample)
    else:
        tot_fs = {}

    # ---------------- E7 timing and E1 on the corpus
    trows = []
    for d in data:
        s, rid = d["scan"], d["repo"]["full_name"]
        for ph, v in s["collect"]["seconds"].items():
            trows.append({"repo": rid, "mode": "both", "phase": ph, "seconds": v, "load_average": s["collect"]["load_start"], "cache": "warm-ish (OSV/PyPI/git cached by earlier runs)"})
        for mode, md in s["modes"].items():
            for ph, v in md["seconds"].items():
                trows.append({"repo": rid, "mode": mode, "phase": ph, "seconds": v, "load_average": md["load_start"], "cache": "warm"})
            trows.append({"repo": rid, "mode": mode, "phase": "analyse_total", "seconds": md["wall_s"], "load_average": md["load_start"], "cache": "warm"})
        trows.append({"repo": rid, "mode": "-", "phase": "osv-scanner (median of 3)", "seconds": s["osv_scanner"]["median_s"],
                      "load_average": s["osv_scanner"]["runs"][0]["load"], "cache": "n/a"})
    write_csv(out / "timing.csv", trows)
    write_csv(out / "mapping_coverage_corpus.csv", [{"tier": t, "outcome": o, "count": c} for (t, o), c in sorted(tier_rows.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1])))])

    # ---------------- summary
    n_equal = sum(1 for p in par if p["vulnerable_pins_equal"])
    zlo, zhi = wilson(Yt, Zt)
    slo, shi = wilson(Yst, Zt)
    prec_lb = (conf[("reachable", "executed")] / reach_V) if reach_V else None
    summary = {
        "n_repos": len(data), "formats": dict(collections.Counter(r["format"] for r in per_repo)),
        "osv_scanner_alerts": tot["osv_scanner_alerts"], "kept": tot["kept"], "X_pooled": round(X, 4),
        "X_macro": round(statistics.fmean(xs), 4) if xs else None, "X_macro_ci95": [round(boots[24], 4), round(boots[974], 4)],
        "X_per_repo_range": [min(xs), max(xs)] if xs else None,
        "X_by_basis_points": {b: round(tot[f"unreach_{b}"] / max(1, tot["osv_scanner_alerts"]), 4) for b in ("no_path", "package_not_imported", "not_installed")},
        "labels_prod": {k: tot[k] for k in ("reachable", "unknown", "not_applicable", "unreachable")},
        "V": tot["verifiable"], "alerts_of_test_runner_packages_left_out": harness_total, "Z": Zt, "Y": Yt, "Y_strict": Yst,
        "recall_Y_over_Z": round(Yt / Zt, 4) if Zt else None, "recall_ci95": [round(zlo, 4), round(zhi, 4)],
        "recall_strict": round(Yst / Zt, 4) if Zt else None, "recall_strict_ci95": [round(slo, 4), round(shi, 4)],
        "false_negatives": sum(r["config"] == "default" and r["kind"] == "false negative" for r in fn_rows),
        "false_negatives_hazards_off": sum(r["config"] == "hazards=off" and r["kind"] == "false negative" for r in fn_rows),
        "firm_misses_kept_as_unknown": sum(r["config"] == "default" and r["kind"] != "false negative" for r in fn_rows), "precision_reachable_lower_bound": round(prec_lb, 4) if prec_lb is not None else None,
        "function_level": ({**tot_fs, "recall_firm_or_weak": round(tot_fs["reached_firm_or_weak"] / max(1, tot_fs["executed_dependency_functions"]), 4),
                            "recall_firm": round(tot_fs["reached_firm"] / max(1, tot_fs["executed_dependency_functions"]), 4)} if tot_fs else None),
        "parity_equal_vulnerable_pins": f"{n_equal} of {len(par)}", "parity_share": round(n_equal / len(par), 4) if par else None,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    return summary


if __name__ == "__main__":
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else ROOT / "results"
    print(json.dumps(evaluate(out), indent=1))
