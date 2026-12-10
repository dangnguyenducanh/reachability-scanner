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
         "witness": [], "witness_locations": [], "hazards": []}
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
    witness_locations(alerts, prog, dest, root)
    secs["label"] = time.perf_counter() - t0
    stats = cg.stats()
    stats["unavailable"] = unavailable
    if keep is not None:
        keep.update(prog=prog, cg=cg, entries=entries, unavailable=unavailable)
    return entries.to_dict(), stats, secs


def witness_locations(alerts: list[dict], prog: Program, dest: dict[str, Path], root: Path) -> None:
    """Add `witness_locations` (file, line, package) next to every witness frame, for SARIF and the PR comment.
    Project files are relative to the scanned root, dependency files to the unpacked source of the package."""
    root = root.resolve()
    for a in alerts:
        locs = []
        for frame in a["witness"]:
            mod, _, qual = frame.partition(":")
            mf = prog.files.get(mod)
            if mf is None:
                locs.append(None)
                continue
            base = root if mf.dist is None else dest.get(mf.dist)
            try:
                rel = mf.path.resolve().relative_to(base.resolve()).as_posix()
            except (ValueError, AttributeError):
                rel = mf.path.as_posix()
            m = prog.mods.get(mod)
            line = 1
            if m is not None and qual in m.funcs and m.funcs[qual].defs:
                line = m.funcs[qual].defs[0].lineno
            elif m is not None and qual == "<main>" and m.main_blocks:
                line = m.main_blocks[0].lineno
            locs.append({"file": rel, "line": line, "package": mf.dist})
        a["witness_locations"] = locs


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


# `security-severity` is read by GitHub code scanning (0 to 10).  OSV gives a severity word and a CVSS vector string; I
# map the word instead of computing a score from the vector (the vector is kept in the OSV cache, not in the report).
SEVERITY_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MODERATE": "5.5", "MEDIUM": "5.5", "LOW": "3.0"}
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def _flow_location(frame: str, loc: dict | None) -> dict:
    out: dict = {"message": {"text": frame}, "logicalLocations": [{"fullyQualifiedName": frame}]}
    if loc:
        out["physicalLocation"] = {"artifactLocation": {"uri": loc["file"]}, "region": {"startLine": loc["line"]}}
        if loc["package"]:
            out["properties"] = {"package": loc["package"]}
    return {"location": out}


def to_sarif(report: dict) -> dict:
    """SARIF 2.1.0: one rule per advisory group, one result per alert that is not `unreachable` (SPEC 10.2)."""
    pins = {(p["name"], p["version"]): p for p in report["inventory"]["packages"]}
    rules: list[dict] = []
    index: dict[str, int] = {}
    results = []
    for a in report["alerts"]:
        if a["label"] == "unreachable":
            continue
        if a["id"] not in index:
            index[a["id"]] = len(rules)
            rule = {"id": a["id"], "shortDescription": {"text": a["summary"] or a["id"]},
                    "helpUri": f"https://osv.dev/vulnerability/{a['id']}",
                    "properties": {"tags": ["security", "dependency"]}}
            if a["severity"] and a["severity"].upper() in SEVERITY_SCORE:
                rule["properties"]["security-severity"] = SEVERITY_SCORE[a["severity"].upper()]
            rules.append(rule)
        pin = pins.get((a["package"], a["version"]), {})
        fixed = ", ".join(a["fixed_versions"]) or "none known"
        loc: dict = {"artifactLocation": {"uri": pin.get("lockfile") or "."}}
        if pin.get("line"):
            loc["region"] = {"startLine": pin["line"]}
        r = {"ruleId": a["id"], "ruleIndex": index[a["id"]],
             "level": "error" if a["label"] == "reachable" else "warning",
             "message": {"text": f"{a['package']}=={a['version']}: {a['label']} ({a['basis']}); fixed in {fixed}."},
             "locations": [{"physicalLocation": loc}],
             "partialFingerprints": {"reachscan/v1": f"{a['id']}:{a['package']}:{a['version']}"},
             "properties": {"label": a["label"], "basis": a["basis"], "tier": a["mapping"]["tier"],
                            "package": a["package"], "version": a["version"]}}
        if a["witness"]:
            locs = a.get("witness_locations") or [None] * len(a["witness"])
            r["codeFlows"] = [{"threadFlows": [{"locations": [_flow_location(f, l) for f, l in zip(a["witness"], locs)]}]}]
        results.append(r)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "reachscan", "version": report["tool"]["version"], "rules": rules}},
                      "results": results}]}


def dumps(report: dict) -> str:
    return json.dumps(report, indent=2)
