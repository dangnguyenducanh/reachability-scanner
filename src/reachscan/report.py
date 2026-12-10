"""Collect alerts (advisory group + fix mapping + symbols) and render them.

Step 1 has no call graph yet: every alert that is not malware is labelled
`unknown` with basis `not-yet-analysed`.  The label code of the next step
replaces that one assignment.
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .fixes import FixInfo, Fixes
from .inventory import Inventory, Pkg
from .osv import AlertGroup, Osv
from .sources import SourceUnavailable, Sources, module_files
from .symbols import SymbolResult, extract


def _alert(group: AlertGroup, pkg: Pkg, fixes: Fixes, sources: Sources) -> dict:
    a = {"id": group.id, "aliases": group.aliases + [i for i in group.ids if i != group.id],
         "package": group.package, "version": group.version, "severity": group.severity,
         "fixed_versions": group.fixed_versions, "summary": group.summary,
         "label": "unknown", "basis": "not-yet-analysed", "symbols": [],
         "mapping": {"tier": None, "commits": [], "unmapped_reason": None, "broad_fix": False},
         "witness": [], "hazards": []}
    if group.malware:
        a.update(label="not_applicable", basis="malware")
        return a
    fix: FixInfo = fixes.find(group)
    a["mapping"].update(tier=fix.tier, commits=[f"{c.repo}@{c.sha[:12]}" for c in fix.commits],
                        unmapped_reason=fix.unmapped_reason)
    if fix.unmapped_reason:
        return a
    try:
        dest = sources.fetch(pkg)
    except SourceUnavailable as e:
        a.update(basis="source-unavailable")
        a["mapping"]["unmapped_reason"] = f"source_unavailable: {e}"
        return a
    res: SymbolResult = extract(fix, module_files(dest), lambda rel: _read(dest / rel))
    a["symbols"] = [s.to_dict() for s in res.symbols]
    a["mapping"]["broad_fix"] = res.broad_fix
    if res.reason:
        a["mapping"]["unmapped_reason"] = res.reason
    return a


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def collect(inv: Inventory, osv: Osv, fixes: Fixes, sources: Sources, jobs: int = 4) -> tuple[list[dict], dict]:
    """Alerts for every pinned package, plus per-phase seconds."""
    t = {}
    t0 = time.perf_counter()
    groups = osv.alerts(inv.packages)
    t["osv"] = time.perf_counter() - t0
    pkg_of = {(p.name, p.version): p for p in inv.packages}
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        alerts = list(ex.map(lambda g: _alert(g, pkg_of[(g.package, g.version)], fixes, sources), groups))
    t["fixes_symbols"] = time.perf_counter() - t0
    return alerts, t


def build_report(root: str, inv: Inventory, alerts: list[dict], seconds: dict, entries: dict | None = None) -> dict:
    return {
        "schema": 1,
        "tool": {"name": "reachscan", "version": __version__},
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": root,
        "entries": entries or {"mode": "none", "count": 0, "items": []},
        "inventory": {"lockfiles": inv.lockfiles, "packages": [p.to_dict() for p in inv.packages],
                      "skipped": [s.to_dict() for s in inv.skipped]},
        "alerts": alerts,
        "stats": {"seconds": {k: round(v, 3) for k, v in seconds.items()}},
    }


def render_table(report: dict, show_all: bool = False) -> str:
    rows = [a for a in report["alerts"] if show_all or a["label"] != "unreachable"]
    out = [f"{'ID':<24} {'PACKAGE':<22} {'LABEL':<14} {'BASIS':<18} SYMBOLS"]
    for a in rows:
        syms = ", ".join(f"{s['module']}:{s['qualname']}" for s in a["symbols"][:3])
        if len(a["symbols"]) > 3:
            syms += f" (+{len(a['symbols']) - 3})"
        if not syms:
            syms = f"unmapped ({a['mapping']['unmapped_reason']})" if a["mapping"]["unmapped_reason"] else "-"
        out.append(f"{a['id']:<24} {a['package'] + '==' + a['version']:<22} {a['label']:<14} {a['basis']:<18} {syms}")
    for s in report["inventory"]["skipped"]:
        out.append(f"skipped: {s['text']} ({s['reason']}) in {s['lockfile']}")
    return "\n".join(out)


def dumps(report: dict) -> str:
    return json.dumps(report, indent=2)
