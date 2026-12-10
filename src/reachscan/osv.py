"""OSV client with a persistent on-disk cache, and alias grouping of advisories.

Version matching is done by the OSV server (PEP 440 ordering); this module never
compares versions itself.  A request whose cache file exists is never repeated.
"""
from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .inventory import Pkg, norm

API = "https://api.osv.dev/v1"
BATCH = 500
_PREFER = ("GHSA-", "PYSEC-", "CVE-")  # group id preference (SPEC 5.2.4)


class OfflineCacheMiss(Exception):
    """--offline and the answer is not in the cache (CLI exit code 3)."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+@=-]", "_", s)


@dataclass
class AlertGroup:
    """All OSV records that describe the same issue for one package version."""
    id: str
    package: str
    version: str
    ids: list[str]                      # ids of the returned records in this group
    aliases: list[str]                  # every other id seen (aliases of the records)
    summary: str
    severity: str | None
    fixed_versions: list[str]
    references: list[dict]
    records: list[dict] = field(repr=False, default_factory=list)  # raw OSV records (kept for the fix finder)

    @property
    def malware(self) -> bool:
        return any(i.startswith("MAL-") for i in self.ids)


class Osv:
    def __init__(self, cache_dir: Path, offline: bool = False, refresh: bool = False, sleep=time.sleep):
        self.dir = Path(cache_dir) / "osv"
        self.offline, self.refresh, self._sleep = offline, refresh, sleep
        self.http_requests = 0  # the test "second run does zero requests" reads this
        self._count = threading.Lock()
        (self.dir / "query").mkdir(parents=True, exist_ok=True)
        (self.dir / "vulns").mkdir(parents=True, exist_ok=True)

    # ---- transport (the single place that touches the network) -------------------
    def _http(self, method: str, url: str, body: dict | None = None) -> dict:
        if self.offline:
            raise OfflineCacheMiss(url)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json", "User-Agent": "reachscan/0.1"})
        for attempt in range(5):
            with self._count:
                self.http_requests += 1
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code < 500 and e.code != 429:
                    raise
            except (urllib.error.URLError, TimeoutError):
                pass
            self._sleep(2 ** attempt)
        raise RuntimeError(f"OSV request failed after retries: {url}")

    # ---- cache --------------------------------------------------------------------
    def _cached(self, path: Path):
        if path.is_file() and not self.refresh:
            return json.loads(path.read_text())
        return None

    # ---- queries ------------------------------------------------------------------
    def query(self, pkgs: list[Pkg]) -> dict[tuple[str, str], list[str]]:
        """(name, version) -> OSV ids that affect it.  Cached per name@version."""
        out: dict[tuple[str, str], list[str]] = {}
        todo: list[tuple[str, str]] = []
        for key in dict.fromkeys((p.name, p.version) for p in pkgs):
            hit = self._cached(self.dir / "query" / f"{_safe(key[0])}@{_safe(key[1])}.json")
            if hit is not None:
                out[key] = hit["ids"]
            else:
                todo.append(key)
        for i in range(0, len(todo), BATCH):
            chunk = todo[i:i + BATCH]
            ids: dict[tuple[str, str], list[str]] = {k: [] for k in chunk}
            pending = {k: None for k in chunk}  # key -> page token for the next request
            while pending:
                keys = list(pending)
                queries = []
                for k in keys:
                    q = {"package": {"name": k[0], "ecosystem": "PyPI"}, "version": k[1]}
                    if pending[k]:
                        q["page_token"] = pending[k]
                    queries.append(q)
                resp = self._http("POST", f"{API}/querybatch", {"queries": queries})
                pending = {}
                for k, r in zip(keys, resp["results"]):
                    ids[k].extend(v["id"] for v in r.get("vulns", []))
                    if r.get("next_page_token"):
                        pending[k] = r["next_page_token"]
            for k, v in ids.items():
                v = sorted(set(v))
                (self.dir / "query" / f"{_safe(k[0])}@{_safe(k[1])}.json").write_text(
                    json.dumps({"name": k[0], "version": k[1], "fetched_at": _now(), "ids": v}))
                out[k] = v
        return out

    def vuln(self, vid: str) -> dict:
        path = self.dir / "vulns" / f"{_safe(vid)}.json"
        hit = self._cached(path)
        if hit is not None:
            return hit
        rec = self._http("GET", f"{API}/vulns/{vid}")
        path.write_text(json.dumps(rec))
        return rec

    # ---- alert groups ---------------------------------------------------------------
    def alerts(self, pkgs: list[Pkg]) -> list[AlertGroup]:
        found = self.query(pkgs)
        # record downloads are independent GETs of ~0.7 s each: 64 of them took 42 s one after the other
        with ThreadPoolExecutor(max_workers=8) as ex:
            records = dict(zip(sorted({i for ids in found.values() for i in ids}),
                               ex.map(self.vuln, sorted({i for ids in found.values() for i in ids}))))
        groups: list[AlertGroup] = []
        for (name, version), ids in sorted(found.items()):
            recs = [records[i] for i in ids]
            groups.extend(group_records(name, version, recs))
        return groups


def group_records(name: str, version: str, recs: list[dict]) -> list[AlertGroup]:
    """Drop withdrawn records, then union-find over id and aliases (SPEC 5.2)."""
    recs = [r for r in recs if not r.get("withdrawn")]
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for r in recs:
        for a in r.get("aliases", []):
            parent[find(a)] = find(r["id"])
        find(r["id"])
    buckets: dict[str, list[dict]] = {}
    for r in recs:
        buckets.setdefault(find(r["id"]), []).append(r)
    members: dict[str, set[str]] = {}
    for x in list(parent):
        members.setdefault(find(x), set()).add(x)
    out = []
    for root, rs in buckets.items():
        everything = sorted(members[root])
        gid = next((sorted(i for i in everything if i.startswith(p))[0] for p in _PREFER
                    if any(i.startswith(p) for i in everything)), everything[0])
        rs = sorted(rs, key=lambda r: r["id"])
        ids = [r["id"] for r in rs]
        out.append(AlertGroup(
            id=gid, package=name, version=version, ids=ids,
            aliases=[i for i in everything if i not in ids],
            summary=next((r["summary"] for r in rs if r.get("summary")), ""),
            severity=_severity(rs),
            fixed_versions=_fixed_versions(rs, name),
            references=_dedupe_refs(rs),
            records=rs,
        ))
    return sorted(out, key=lambda g: g.id)


def _severity(recs: list[dict]) -> str | None:
    for r in recs:
        s = (r.get("database_specific") or {}).get("severity")
        if s:
            return str(s).upper()
    for r in recs:
        for s in r.get("severity", []):
            if s.get("score"):
                return s["score"]  # CVSS vector string; turning it into a word is not needed here
    return None


def _fixed_versions(recs: list[dict], name: str) -> list[str]:
    fixed: list[str] = []
    for r in recs:
        for a in r.get("affected", []):
            pkg = a.get("package", {})
            if pkg.get("ecosystem") != "PyPI" or norm(pkg.get("name", "")) != name:
                continue
            for rng in a.get("ranges", []):
                if rng.get("type") == "GIT":
                    continue
                fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return sorted(set(fixed))


def _dedupe_refs(recs: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in recs:
        for ref in r.get("references", []):
            if ref["url"] not in seen:
                seen.add(ref["url"])
                out.append(ref)
    return out
