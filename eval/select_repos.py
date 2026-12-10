"""Choose the evaluation repositories by the pre-registered rule of SPEC 6.2.

    python eval/select_repos.py search    # GitHub search, <= 15 requests, 7 s apart, cached in corpus/candidates.json
    python eval/select_repos.py probe     # lockfile probe with plain git, 8 clones in parallel, cached in data/corpus/probe
    python eval/select_repos.py filter    # cheap filters in the order of the rule -> corpus/selection_log.csv,
                                          # corpus/pool_ranked.json (survivors, hash order)

The expensive filters (container install, test run) and the quotas are applied by `eval/run_corpus.py`, which walks
`pool_ranked.json` in order.  Because every filter judges one candidate on its own, applying the cheap ones to the whole
pool first and the expensive ones lazily in hash order gives the same accepted set as applying them all eagerly.
No token is used: the search is unauthenticated (10 requests a minute) and everything else is plain `git`.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

CORPUS = ROOT / "corpus"
DATA = ROOT / "data" / "corpus"
SALT = "reachscan-2026-12"
LOCKS = ["uv.lock", "poetry.lock", "requirements.txt"]          # order = format priority (SPEC 6.2.4)
SUBDIRS = ["backend", "server", "app", "api"]                    # the "second pass" directories of SPEC 6.2.2
GIT_ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true"}


def rank_key(full_name: str) -> str:
    return hashlib.sha256((SALT + full_name).encode()).hexdigest()


def _git(*args: str, cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "protocol.file.allow=never", *args], cwd=cwd, env=GIT_ENV, capture_output=True,
                          text=True, timeout=timeout)


# ------------------------------------------------------------------ search
def search() -> None:
    queries = []
    q = "language:Python stars:>=300 pushed:>=2024-01-01 size:<=150000"
    queries += [("stars", p) for p in range(1, 11)] + [("updated", p) for p in range(1, 6)]
    cache = CORPUS / "candidates.json"
    have = json.loads(cache.read_text()) if cache.exists() else {"queries": {}, "repos": {}}
    for sort, page in queries:
        key = f"{sort}:{page}"
        if isinstance(have["queries"].get(key), int):
            continue
        url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
            {"q": q, "sort": sort, "order": "desc", "per_page": 100, "page": page})
        req = urllib.request.Request(url, headers={"User-Agent": "reachscan-eval", "Accept": "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                items = json.load(r)["items"]
        except Exception as e:            # a truncated candidate list is acceptable (the seed list is separate)
            print(f"search {key} failed: {e}", flush=True)
            have["queries"][key] = f"failed: {e}"
            time.sleep(7)
            continue
        for it in items:
            have["repos"].setdefault(it["full_name"], {"size_kb": it["size"], "stars": it["stargazers_count"],
                                                       "default_branch": it["default_branch"], "pushed_at": it["pushed_at"]})
        have["queries"][key] = len(items)
        print(f"search {key}: {len(items)} items, pool {len(have['repos'])}", flush=True)
        cache.write_text(json.dumps(have, indent=1, sort_keys=True))
        time.sleep(7)                     # 10 requests a minute unauthenticated
    cache.write_text(json.dumps(have, indent=1, sort_keys=True))


def pool() -> dict[str, dict]:
    """Union of the search result and the committed seed list."""
    out: dict[str, dict] = {}
    cand = CORPUS / "candidates.json"
    if cand.exists():
        out.update({k: {**v, "source": "search"} for k, v in json.loads(cand.read_text())["repos"].items()})
    for line in (CORPUS / "seed_candidates.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.setdefault(line, {"source": "seed"})
            if out[line].get("source") == "search":
                out[line]["source"] = "search+seed"
    return out


# ------------------------------------------------------------------ probe
def probe_one(full_name: str) -> dict:
    """Blobless depth-1 clone, no checkout: HEAD sha, and which lockfiles exist at the root or in backend/server/app/api."""
    dest = DATA / "probe" / full_name.replace("/", "__")
    res = dest.with_suffix(".json")
    if res.exists():
        return json.loads(res.read_text())
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    info: dict = {"full_name": full_name}
    try:
        p = _git("clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--quiet",
                 f"https://github.com/{full_name}.git", str(dest))
        if p.returncode != 0:
            info["error"] = "clone_failed: " + (p.stderr.strip().splitlines() or ["?"])[-1][:200]
        else:
            info["sha"] = _git("rev-parse", "HEAD", cwd=dest).stdout.strip()
            names = _git("ls-tree", "-r", "--name-only", "HEAD", cwd=dest).stdout.splitlines()
            info["locks"] = [n for n in names if n.split("/")[-1] in LOCKS and n.count("/") <= 1
                             and (n.count("/") == 0 or n.split("/")[0] in SUBDIRS)]
            info["n_files"] = len(names)
            info["test_files"] = [n for n in names if n.endswith(".py") and _is_test_path(n)]
            info["has_pyproject"] = "pyproject.toml" in names
    except subprocess.TimeoutExpired:
        info["error"] = "clone_timeout"
    finally:
        shutil.rmtree(dest, ignore_errors=True)    # the probe is cached as JSON; the clone is not needed again
    res.write_text(json.dumps(info))
    return info


def _is_test_path(n: str) -> bool:
    b = n.rsplit("/", 1)[-1]
    return b.startswith("test_") or b.endswith("_test.py") or "/tests/" in "/" + n or "/test/" in "/" + n


def probe_all(workers: int = 8) -> None:
    names = sorted(pool(), key=rank_key)
    with ThreadPoolExecutor(workers) as ex:
        for i, info in enumerate(ex.map(probe_one, names)):
            if i % 50 == 0:
                print(f"probed {i}/{len(names)}", flush=True)


# ------------------------------------------------------------------ cheap filters
def choose_lock(locks: list[str]) -> str | None:
    """Root lockfiles beat sub-directory ones; within a directory uv.lock > poetry.lock > requirements.txt."""
    if not locks:
        return None
    return sorted(locks, key=lambda n: (n.count("/"), LOCKS.index(n.split("/")[-1]), n))[0]


def py312_ok(pyproject_text: str | None) -> bool:
    if not pyproject_text:
        return True
    import tomllib
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    try:
        d = tomllib.loads(pyproject_text)
    except Exception:
        return True
    spec = (d.get("project") or {}).get("requires-python") or (((d.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).get("python")
    if not isinstance(spec, str):
        return True
    try:
        return SpecifierSet(spec.replace("^", ">=").replace("~", "~=") if spec[:1] in "^~" and "," not in spec else spec).contains("3.12.8")
    except InvalidSpecifier:
        return True


def count_tests(source: str) -> int:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return 0
    return sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test") for n in ast.walk(tree))


def checkout(full_name: str, sha: str, dest: Path) -> bool:
    """Shallow checkout of exactly `sha` (the frozen commit)."""
    if (dest / ".git").exists():
        return True
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    ok = _git("init", "-q", cwd=dest).returncode == 0
    ok = ok and _git("remote", "add", "origin", f"https://github.com/{full_name}.git", cwd=dest).returncode == 0
    ok = ok and _git("fetch", "-q", "--depth", "1", "origin", sha, cwd=dest, timeout=600).returncode == 0
    ok = ok and _git("-c", "core.hooksPath=/dev/null", "checkout", "-q", "FETCH_HEAD", cwd=dest, timeout=600).returncode == 0
    if not ok:
        shutil.rmtree(dest, ignore_errors=True)
    return ok


def judge(full_name: str, source: str, osv, osv_lock, max_checkout_mb: int) -> dict:
    """Apply the cheap filters of SPEC 6.2.3 in their order to one candidate.  Cached in data/corpus/filter/<id>.json."""
    from reachscan.inventory import read_inventory

    cache = DATA / "filter" / (full_name.replace("/", "__") + ".json")
    if cache.exists():
        row = json.loads(cache.read_text())
        row["source"] = source
        return row
    row = {"rank_hash": rank_key(full_name)[:12], "full_name": full_name, "source": source, "rejected_at": "", "detail": ""}
    work = DATA / "checkout" / full_name.replace("/", "__")

    def reject(stage: str, detail: str = "") -> dict:
        row["rejected_at"], row["detail"] = stage, detail
        shutil.rmtree(work, ignore_errors=True)   # disk budget: only survivors keep their checkout
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(row))
        return row

    pr_file = DATA / "probe" / (full_name.replace("/", "__") + ".json")
    info = json.loads(pr_file.read_text()) if pr_file.exists() else {"error": "not_probed"}
    if "error" in info:
        return reject("probe", info["error"])
    lock = choose_lock(info["locks"])
    if lock is None:
        return reject("lockfile", "no uv.lock/poetry.lock/requirements.txt at the root or in backend/server/app/api")
    if not checkout(full_name, info["sha"], work):
        return reject("checkout", "fetch of the probed commit failed")
    mb = sum(f.stat().st_size for f in work.rglob("*") if f.is_file() and ".git" not in f.parts) / 1e6
    if mb > max_checkout_mb:
        return reject("size", f"checkout {mb:.0f} MB > {max_checkout_mb} MB")
    lockpath = work / lock
    try:
        inv = read_inventory([lockpath], lockpath.parent)
    except Exception as e:
        return reject("lockfile", f"unreadable: {str(e)[:100]}")
    row.update(lock=lock, format=lock.split("/")[-1], sha=info["sha"], pins=len(inv.packages))
    if row["format"] == "requirements.txt":
        lines = [ln for ln in lockpath.read_text(errors="replace").splitlines() if ln.strip() and not ln.strip().startswith(("#", "-"))]
        row["pinned_share"] = round(len(inv.packages) / max(1, len(lines)), 2)
        if len(inv.packages) < 10 or row["pinned_share"] < 0.8:
            return reject("pins", f"{len(inv.packages)} pins, {row['pinned_share']:.0%} of lines pinned")
    elif len(inv.packages) < 10:
        return reject("pins", f"{len(inv.packages)} pins")
    pyproject = lockpath.parent / "pyproject.toml"
    if not py312_ok(pyproject.read_text(errors="replace") if pyproject.exists() else None):
        return reject("python", "requires-python excludes 3.12")
    try:
        with osv_lock:                       # the OSV client keeps request counters: one candidate at a time
            groups = osv.alerts(inv.packages)
    except Exception as e:
        return reject("osv", f"query failed: {str(e)[:100]}")
    n_groups = sum(1 for g in groups if not g.malware)
    row["alert_groups"] = n_groups
    if n_groups < 2:
        return reject("alerts", f"{n_groups} non-malware alert groups")
    n_tests = sum(count_tests((work / t).read_text(errors="replace")) for t in info["test_files"][:3000] if (work / t).is_file())
    row["tests_found"] = n_tests
    if n_tests < 20:
        return reject("tests", f"{n_tests} test functions found by ast")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(row))
    return row


def filter_all(max_survivors: int = 100, max_checkout_mb: int = 150, workers: int = 6) -> None:
    """Walk the pool in hash order, 'workers' candidates at a time, until `max_survivors` survived the cheap filters.
    Candidates beyond that point are not looked at (the container walk accepts at most 30 and stops long before)."""
    import threading

    from reachscan.osv import Osv

    osv, osv_lock = Osv(ROOT / "data" / "cache"), threading.Lock()
    pl = pool()
    order = sorted(pl, key=rank_key)
    log, survivors = [], []
    with ThreadPoolExecutor(workers) as ex:
        for i in range(0, len(order), workers):
            chunk = order[i:i + workers]
            for row in ex.map(lambda n: judge(n, pl[n]["source"], osv, osv_lock, max_checkout_mb), chunk):
                log.append(row)
                if not row["rejected_at"]:
                    survivors.append({k: row[k] for k in ("full_name", "source", "sha", "lock", "format", "pins", "alert_groups", "tests_found", "rank_hash")})
                    print(f"survivor {len(survivors)}: {row['full_name']} {row['lock']} pins={row['pins']} groups={row['alert_groups']} tests={row['tests_found']}", flush=True)
            if len(survivors) >= max_survivors:
                break
            (CORPUS / "pool_ranked.json").write_text(json.dumps(survivors, indent=1))
    keys = list(dict.fromkeys(k for r in log for k in r))
    with (CORPUS / "selection_log.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(log)
    (CORPUS / "pool_ranked.json").write_text(json.dumps(survivors, indent=1))
    from collections import Counter
    print(f"walked {len(log)} of {len(order)} candidates in hash order", Counter(r["rejected_at"] or "survivor" for r in log))


if __name__ == "__main__":
    {"search": search, "probe": probe_all, "filter": filter_all}[sys.argv[1]](*([int(sys.argv[2])] if len(sys.argv) > 2 else []))
