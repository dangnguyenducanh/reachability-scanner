"""Walk the ranked pool, apply the quotas, run the container filters, freeze corpus/repos.json (SPEC 6.2.3 to 6.2.5).

    python eval/run_corpus.py [--target 30]     # background it: `setsid nohup ... > logs/run_corpus.log 2>&1 &`

Pass 1 accepts a candidate while its lockfile format has fewer than 10 accepted repos and its owner fewer than 3.
Pass 2 (only if fewer than `target` are accepted) walks the candidates pass 1 skipped, owner cap only.
A candidate is accepted when at least 90 % of the marker-true pins install from wheels and at least 20 tests pass
inside the time limit with no network.  Every tried candidate stays in repos.json with its status.
Resumable: finished ground-truth results are reused (data/gt/<id>/result.json).
"""
from __future__ import annotations

import collections
import datetime
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import ground_truth as gt  # noqa: E402

REPOS = ROOT / "corpus" / "repos.json"


def save(rows: list[dict]) -> None:
    REPOS.write_text(json.dumps(rows, indent=1))


def verdict(r: dict) -> str:
    if "error" in r:
        return "rejected_error"
    if r.get("status") == "rejected_heavy":
        return "rejected_heavy"
    if r.get("status") == "install_below_90":
        return "rejected_install"
    if r.get("passed", 0) < 20:
        return "rejected_tests"
    return "accepted"


def pool_now() -> list[dict]:
    return json.loads((ROOT / "corpus" / "pool_ranked.json").read_text())


def filter_running() -> bool:
    return subprocess.run(["pgrep", "-f", "[s]elect_repos.py filter"], capture_output=True).returncode == 0


def main(target: int = 30) -> None:
    pool = pool_now()
    rows: list[dict] = json.loads(REPOS.read_text()) if REPOS.exists() else []
    done = {r["full_name"]: r for r in rows}
    fmt, owner = collections.Counter(), collections.Counter()
    for r in rows:
        if r["status"] == "accepted":
            fmt[r["format"]] += 1
            owner[r["full_name"].split("/")[0]] += 1
    for pass_ in (1, 2):
        rank = -1
        while True:
            # the cheap-filter walk may still be appending survivors (in hash order): wait for the next one
            rank += 1
            pool = pool_now()
            if rank >= len(pool):
                if filter_running():
                    rank -= 1
                    time.sleep(20)
                    continue
                break
            e = pool[rank]
            if sum(fmt.values()) >= target:
                break
            if e["full_name"] in done:
                continue
            o = e["full_name"].split("/")[0]
            if owner[o] >= 3 or (pass_ == 1 and fmt[e["format"]] >= 10):
                continue
            print(f"[{datetime.datetime.now():%H:%M:%S}] pass {pass_} rank {rank} {e['full_name']} ({e['format']})", flush=True)
            r = gt.run(e)
            v = verdict(r)
            row = {"full_name": e["full_name"], "commit": e["sha"], "lockfile": e["lock"], "format": e["format"],
                   "selection_rank": rank, "pass": pass_, "date": datetime.date.today().isoformat(), "status": v,
                   "source": e["source"], "pins": e["pins"], "alert_groups_osv": e["alert_groups"],
                   **{k: r.get(k) for k in ("passed", "failed", "errors", "skipped", "timed_out", "wall_s", "install_rate",
                                            "pins_installable", "files", "error")}}
            rows.append(row)
            done[e["full_name"]] = row
            save(rows)
            print(f"   -> {v}: passed={r.get('passed')} install_rate={r.get('install_rate')} wall={r.get('wall_s')}s {r.get('error', '')}", flush=True)
            cache = ROOT / "data" / "uv-cache"          # disk budget: the venvs are gone, so the cache is only a download cache
            if cache.exists() and sum(f.stat().st_size for f in cache.rglob("*") if f.is_file()) > 3e9:
                shutil.rmtree(cache, ignore_errors=True)
            if v == "accepted":
                fmt[e["format"]] += 1
                owner[o] += 1
            else:       # a rejected repository's checkout is not needed again (disk budget)
                shutil.rmtree(ROOT / "data" / "corpus" / "checkout" / gt.rid(e["full_name"]), ignore_errors=True)
        if sum(fmt.values()) >= target:
            break
    print("accepted:", sum(fmt.values()), dict(fmt), flush=True)


def precompute(target: int) -> None:
    """Extra worker: run the container filters for candidates ahead of the decision walk.  It only fills the result cache
    (data/gt/<id>/result.json); `main` takes every accept/reject decision, in hash order, from the stored results."""
    i = 0
    while True:
        rows = json.loads(REPOS.read_text()) if REPOS.exists() else []
        if sum(r["status"] == "accepted" for r in rows) >= target:
            return
        pool = pool_now()
        todo = [e for e in pool if not (ROOT / "data" / "gt" / gt.rid(e["full_name"]) / "result.json").exists()
                and not (ROOT / "data" / "gt" / f"{gt.rid(e['full_name'])}.lock").exists()]
        if not todo:
            if not filter_running():
                return
            time.sleep(20)
            continue
        e = todo[0]
        print(f"[{datetime.datetime.now():%H:%M:%S}] precompute {e['full_name']}", flush=True)
        try:
            r = gt.run(e)
            print(f"   -> {verdict(r)} passed={r.get('passed')}", flush=True)
        except Exception as ex:
            print(f"   -> error {ex}", flush=True)


if __name__ == "__main__":
    if "--precompute" in sys.argv:
        precompute(int(sys.argv[sys.argv.index("--target") + 1]) if "--target" in sys.argv else 30)
        sys.exit(0)
    main(int(sys.argv[sys.argv.index("--target") + 1]) if "--target" in sys.argv else 30)
