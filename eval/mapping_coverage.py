"""E1: how many advisories can be mapped to vulnerable functions at all?

    python eval/mapping_coverage.py [--sample 300] [--seed 20261210] [--jobs 4]

scope=*_excl_tensorflow  the same without the tensorflow, tensorflow-cpu and tensorflow-gpu packages: they are 15 % of the
             groups and almost all of their fixes are C++ (no Python change), which dominates the "no function" share.
scope=dump   every non-malware, non-withdrawn record of the OSV PyPI dump, grouped by alias
             (per package).  Counts which fix-commit tier offers a candidate (static, no network).
scope=sample a seeded random sample of those groups is run through the real pipeline
             (git fetch of the fix, symbol extraction against the shipped wheel/sdist of the
             newest affected version listed in the record).  This measures what actually survives:
             "fix commit found" is not "function found".

Output: results/mapping_coverage.csv (scope, stage, reason, count, share) and a note on the
dump file used.  The dump is downloaded once to data/osv/.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import urllib.request
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from reachscan.fixes import Fixes, candidates  # noqa: E402
from reachscan.inventory import Pkg, norm  # noqa: E402
from reachscan.osv import AlertGroup  # noqa: E402
from reachscan.sources import SourceUnavailable, Sources, module_files  # noqa: E402
from reachscan.symbols import extract  # noqa: E402

DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def load_dump(path: Path) -> list[dict]:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(DUMP_URL, timeout=300) as r, open(path, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
    recs = []
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.endswith(".json"):
                recs.append(json.loads(z.read(n)))
    return recs


def groups_of(recs: list[dict]) -> list[AlertGroup]:
    """Union-find over id and aliases, separately per package, so a CVE shared by two packages is two groups."""
    by_pkg: dict[str, list[dict]] = {}
    for r in recs:
        if r["id"].startswith("MAL-") or r.get("withdrawn"):
            continue
        for name in {norm(a["package"]["name"]) for a in r.get("affected", []) if a.get("package", {}).get("ecosystem") == "PyPI"}:
            by_pkg.setdefault(name, []).append(r)
    out = []
    for name, rs in by_pkg.items():
        parent: dict[str, str] = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for r in rs:
            find(r["id"])
            for a in r.get("aliases", []):
                parent[find(a)] = find(r["id"])
        buckets: dict[str, list[dict]] = {}
        for r in rs:
            buckets.setdefault(find(r["id"]), []).append(r)
        for root, brs in buckets.items():
            ids = sorted(r["id"] for r in brs)
            out.append(AlertGroup(id=ids[0], package=name, version="", ids=ids, aliases=[], summary="",
                                  severity=None, fixed_versions=[], references=[], records=brs))
    return sorted(out, key=lambda g: (g.package, g.id))


def static_rows(groups: list[AlertGroup], scope: str = "dump") -> list[dict]:
    t1 = t12 = t123 = 0
    reasons: Counter = Counter()
    for g in groups:
        c = candidates(g)
        t1 += bool(c.t1)
        t12 += bool(c.t1 or c.t2)
        any_c = bool(c.t1 or c.t2 or c.t3)
        t123 += any_c
        if not any_c:
            reasons["ambiguous" if c.rejected_web else "non_github" if c.non_github else "no_ref"] += 1
    n = len(groups)
    rows = [(scope, "candidate_tier", "T1", t1), (scope, "candidate_tier", "T1+T2", t12),
            (scope, "candidate_tier", "T1+T2+T3", t123), (scope, "groups_total", "", n)]
    rows += [(scope, "no_candidate", r, k) for r, k in sorted(reasons.items())]
    return [{"scope": s, "stage": st, "reason": r, "count": k, "share": round(k / n, 4)} for s, st, r, k in rows]


def newest_affected_version(g: AlertGroup) -> str | None:
    best = None
    from packaging.version import InvalidVersion, Version
    for r in g.records:
        for a in r.get("affected", []):
            if norm(a.get("package", {}).get("name", "")) != g.package:
                continue
            for v in a.get("versions", []):
                try:
                    if best is None or Version(v) > Version(best):
                        best = v
                except InvalidVersion:
                    continue
    return best


def sample_outcome(g: AlertGroup, fixes: Fixes, sources: Sources) -> tuple[str, str, str]:
    """-> (stage, reason, tier of the fix commit) of the furthest stage reached."""
    fix = fixes.find(g)
    if fix.unmapped_reason:
        return "fix", fix.unmapped_reason, ""
    ver = newest_affected_version(g)
    if ver is None:
        return "symbols", "no_version_listed", fix.tier
    try:
        dest = sources.fetch(Pkg(g.package, ver, None, "dump"))
    except SourceUnavailable:
        return "symbols", "source_unavailable", fix.tier
    res = extract(fix, module_files(dest), lambda rel: (dest / rel).read_text(errors="replace"))
    if res.reason:
        return "symbols", res.reason, fix.tier
    if any(s.kind == "function" for s in res.symbols):
        return "symbols", "function_symbols", fix.tier
    return "symbols", "module_only", fix.tier


def sample_rows(outcomes: list[tuple[str, str, str]], scope: str) -> list[dict]:
    n = len(outcomes)
    rows = []
    for (stage, reason), k in sorted(Counter((o[0], o[1]) for o in outcomes).items()):
        rows.append({"scope": scope, "stage": stage, "reason": reason, "count": k, "share": round(k / n, 4)})
    for tier, k in sorted(Counter(o[2] for o in outcomes if o[2]).items()):
        rows.append({"scope": scope, "stage": "fix_found_by_tier", "reason": tier, "count": k, "share": round(k / n, 4)})
    for tier in ("T1", "T2", "T3"):  # of the groups whose fix was found by this tier: how many yielded a function symbol
        got = [o for o in outcomes if o[2] == tier]
        if got:
            ok = sum(o[1] == "function_symbols" for o in got)
            rows.append({"scope": scope, "stage": "function_symbols_by_tier", "reason": tier, "count": ok, "share": round(ok / len(got), 4)})
    rows.append({"scope": scope, "stage": "sample_size", "reason": "", "count": n, "share": 1.0})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261210)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", default=str(ROOT / "results" / "mapping_coverage.csv"))
    args = ap.parse_args()
    dump = ROOT / "data" / "osv" / f"pypi-all-{date.today().isoformat()}.zip"
    existing = sorted((ROOT / "data" / "osv").glob("pypi-all-*.zip"))
    if existing and not dump.exists():
        dump = existing[-1]
    recs = load_dump(dump)
    groups = groups_of(recs)
    rows = static_rows(groups) + static_rows([g for g in groups if not g.package.startswith("tensorflow")], "dump_excl_tensorflow")
    print(f"{dump.name}: {len(recs)} records, {len(groups)} non-malware groups", flush=True)
    sample = random.Random(args.seed).sample(groups, min(args.sample, len(groups)))
    cache = ROOT / "data"
    fixes, sources = Fixes(cache), Sources(cache)

    def one(g):
        try:
            return sample_outcome(g, fixes, sources)
        except Exception as e:  # a crash is a result, not something to hide
            return "crash", type(e).__name__, ""

    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        outcomes = list(ex.map(one, sample))
    rows += sample_rows(outcomes, "sample")
    keep = [i for i, g in enumerate(sample) if not g.package.startswith("tensorflow")]
    rows += sample_rows([outcomes[i] for i in keep], "sample_excl_tensorflow")
    rows.append({"scope": "sample", "stage": "seed", "reason": str(args.seed), "count": len(sample), "share": ""})
    rows.append({"scope": "dump", "stage": "source_file", "reason": dump.name, "count": len(recs), "share": ""})
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scope", "stage", "reason", "count", "share"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
