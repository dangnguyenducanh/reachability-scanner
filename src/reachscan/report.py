"""Collect alerts (advisory group + fix mapping + symbols), run the reachability analysis, render the result.

`collect` gives every alert the label `unknown` with basis `not-yet-analysed`; `analyse` builds the call graph
from the entry points and `label_alerts` replaces that placeholder.
"""
from __future__ import annotations

import configparser
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .callgraph import CallGraph, Program
from .entrypoints import find_entries, project_modules
from .fixes import FixInfo, Fixes
from .inventory import Inventory, Pkg
from .label import installed, label_alerts
from .osv import AlertGroup, OfflineCacheMiss, Osv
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


def entry_point_groups(dest: Path) -> set[str]:
    """Entry-point groups a distribution registers (its `entry_points.txt`): plugin lookups by group are hazard H1."""
    groups: set[str] = set()
    for f in dest.glob("*.dist-info/entry_points.txt"):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(f, encoding="utf-8")
        except (configparser.Error, UnicodeDecodeError):
            continue
        groups.update(cp.sections())
    return groups


def analyse(root: Path, inv: Inventory, alerts: list[dict], sources: Sources, mode: str = "prod",
            manual: list[str] | None = None, jobs: int = 4, weak: str = "unknown", hazards: str = "default",
            max_seconds: float = 600.0, keep: dict | None = None) -> tuple[dict, dict, dict]:
    """Call graph from the entry points through the project and every installed pin, then labels (in place).
    Returns (entries, graph stats, seconds per phase).  `keep`, if given, receives the program and call graph so
    that the evaluation can relabel the same graph under other settings without rebuilding it."""
    secs: dict[str, float] = {}
    t0 = time.perf_counter()
    live = [p for p in inv.packages if installed(p.markers)]
    dest: dict[str, Path] = {}
    unavailable: dict[str, str] = {}

    def get(p: Pkg):
        try:
            return p, sources.fetch(p), None
        except (SourceUnavailable, OfflineCacheMiss) as e:  # a missing source never hides an alert: it becomes `unknown`
            return p, None, str(e) or type(e).__name__
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        for p, d, err in ex.map(get, live):
            if d is not None:
                dest.setdefault(p.name, d)
            else:
                unavailable.setdefault(p.name, err)
    secs["sources"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    prog = Program()
    prog.add(project_modules(root), None)
    for name, d in dest.items():
        prog.add({m: d / rel for m, rel in module_files(d).items()}, name)
        prog.dist_groups[name] = entry_point_groups(d)
    entries = find_entries(prog, root, mode, manual)
    prog.closure(sorted({m for m, _q in entries.nodes}))
    prog.forget_unloaded_trees()
    secs["parse"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    cg = CallGraph(prog, max_seconds=max_seconds)
    cg.run(entries.nodes)
    secs["graph"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    label_alerts(alerts, inv, prog, cg, unavailable, weak, hazards)
    secs["label"] = time.perf_counter() - t0
    stats = cg.stats()
    stats["unavailable"] = unavailable
    if keep is not None:
        keep.update(prog=prog, cg=cg, entries=entries, unavailable=unavailable)
    return entries.to_dict(), stats, secs


def build_report(root: str, inv: Inventory, alerts: list[dict], seconds: dict, entries: dict | None = None,
                 graph: dict | None = None) -> dict:
    return {
        "schema": 1,
        "tool": {"name": "reachscan", "version": __version__},
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": root,
        "entries": entries or {"mode": "none", "count": 0, "items": []},
        "inventory": {"lockfiles": inv.lockfiles, "packages": [p.to_dict() for p in inv.packages],
                      "skipped": [s.to_dict() for s in inv.skipped]},
        "alerts": alerts,
        "stats": {"seconds": {k: round(v, 3) for k, v in seconds.items()}, **({"graph": graph} if graph else {})},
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


def explain(report: dict, alerts: list[dict]) -> str:
    out = []
    for a in alerts:
        m = a["mapping"]
        out += [f"{a['id']}  {a['package']}=={a['version']}  severity {a['severity'] or '-'}",
                f"  {a['summary']}",
                f"  aliases: {', '.join(a['aliases']) or '-'}",
                f"  fixed in: {', '.join(a['fixed_versions']) or '-'}",
                f"  label: {a['label']}  basis: {a['basis']}",
                f"  entries: {report['entries']['mode']} ({report['entries']['count']})"]
        if m["tier"]:
            out.append(f"  fix commit ({m['tier']}): {', '.join(m['commits'])}" + ("  [broad fix]" if m["broad_fix"] else ""))
        if m["unmapped_reason"]:
            out.append(f"  no vulnerable function: {m['unmapped_reason']}")
        for s in a["symbols"]:
            out.append(f"  symbol: {s['module']}:{s['qualname']}  ({s['kind']}, {s['confidence']})")
        if a["witness"]:
            out.append("  path from an entry point:")
            out += [f"    {'->' if i else '  '} {f}" for i, f in enumerate(a["witness"])]
        for h in a["hazards"]:
            out.append(f"  hazard {h['kind']} in {h['where']}" + (f" ({h['detail']})" if h["detail"] else ""))
        out.append("")
    return "\n".join(out)


def dumps(report: dict) -> str:
    return json.dumps(report, indent=2)
