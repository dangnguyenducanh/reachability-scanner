"""Command line: `reachscan inventory`, `scan`, `explain` (`diff` and SARIF come with the product step)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import report as rep
from .fixes import Fixes
from .inventory import find_lockfiles, read_inventory
from .osv import OfflineCacheMiss, Osv
from .sources import Sources


def _lockfiles(args) -> list[Path]:
    root = Path(args.path)
    files = [Path(f) for f in args.lockfile] if getattr(args, "lockfile", None) else find_lockfiles(root)
    if not files:
        raise ValueError(f"no uv.lock, poetry.lock or requirements.txt in {root}")
    return files


def _cache_dir(args) -> Path:
    return Path(args.cache_dir or os.environ.get("REACHSCAN_CACHE") or Path.home() / ".cache" / "reachscan")


def cmd_inventory(args) -> int:
    inv = read_inventory(_lockfiles(args), Path(args.path))
    if args.json:
        print(json.dumps(inv.to_dict(), indent=2))
    else:
        for p in inv.packages:
            d = {True: "direct", False: "transitive", None: "?"}[p.direct]
            print(f"{p.name}=={p.version}\t{d}\t{p.lockfile}:{p.line or '-'}" + (f"\t; {p.markers}" if p.markers else ""))
        for s in inv.skipped:
            print(f"skipped\t{s.text}\t{s.reason}\t{s.lockfile}:{s.line or '-'}", file=sys.stderr)
    return 0


def _scan(args) -> tuple[dict, list[dict]] | int:
    """Shared by `scan` and `explain`.  Returns (report, alerts) or an exit code."""
    t0 = time.perf_counter()
    root = Path(args.path)
    inv = read_inventory(_lockfiles(args), root)
    cache = _cache_dir(args)
    osv = Osv(cache, args.offline, args.refresh)
    sources = Sources(cache, args.offline, args.refresh)
    try:
        alerts, secs = rep.collect(inv, osv, Fixes(cache, args.offline, args.refresh), sources, args.jobs)
    except OfflineCacheMiss as e:
        print(f"reachscan: --offline and not in cache: {e}", file=sys.stderr)
        return 3
    entries, graph, more = rep.analyse(root, inv, alerts, sources, args.entries, args.entry, args.jobs,
                                       args.weak, args.hazards)
    secs.update(more)
    secs["total"] = time.perf_counter() - t0
    return rep.build_report(str(args.path), inv, alerts, secs, entries, graph), alerts


def cmd_scan(args) -> int:
    r = _scan(args)
    if isinstance(r, int):
        return r
    report, alerts = r
    if args.format == "json":
        text = rep.dumps(report)
    elif args.format == "table":
        text = rep.render_table(report, args.show_all)
    else:
        raise ValueError("--format sarif arrives in a later build step")
    if args.output:
        Path(args.output).write_text(text + "\n")
    else:
        print(text)
    fail = {"none": set(), "any": {"reachable", "unknown", "not_applicable"},
            "unknown": {"reachable", "unknown"}, "reachable": {"reachable"}}[args.fail_on]
    return 1 if any(a["label"] in fail for a in alerts) else 0


def cmd_explain(args) -> int:
    r = _scan(args)
    if isinstance(r, int):
        return r
    report, _alerts = r
    hits = [a for a in report["alerts"] if args.alert_id == a["id"] or args.alert_id in a["aliases"]]
    if not hits:
        print(f"reachscan: no alert {args.alert_id} in this project", file=sys.stderr)
        return 2
    print(rep.explain(report, hits))
    return 0


def common(sc: argparse.ArgumentParser) -> None:
    sc.add_argument("path", nargs="?", default=".")
    sc.add_argument("--lockfile", action="append")
    sc.add_argument("--entries", choices=["prod", "tests", "library"], default="prod")
    sc.add_argument("--entry", action="append", metavar="MODULE:FUNC", help="explicit entry point (repeatable)")
    sc.add_argument("--cache-dir")
    sc.add_argument("--offline", action="store_true")
    sc.add_argument("--refresh", action="store_true")
    sc.add_argument("--jobs", type=int, default=4)
    # ablation switches (SPEC E6); the defaults are the method
    sc.add_argument("--weak", choices=["unknown", "reachable", "dropped"], default="unknown", help=argparse.SUPPRESS)
    sc.add_argument("--hazards", choices=["default", "off", "strict", "imported-only", "direct-only"], default="default", help=argparse.SUPPRESS)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reachscan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    inv = sub.add_parser("inventory", help="list pinned packages")
    inv.add_argument("path", nargs="?", default=".")
    inv.add_argument("--lockfile", action="append")
    inv.add_argument("--json", action="store_true")
    inv.set_defaults(fn=cmd_inventory)
    sc = sub.add_parser("scan", help="alerts with vulnerable symbols and reachability labels")
    common(sc)
    sc.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    sc.add_argument("--output")
    sc.add_argument("--fail-on", choices=["reachable", "unknown", "any", "none"], default="none")
    sc.add_argument("--show-all", action="store_true")
    sc.set_defaults(fn=cmd_scan)
    ex = sub.add_parser("explain", help="why one alert got its label: symbols, fix commit, witness path")
    ex.add_argument("alert_id")
    common(ex)
    ex.set_defaults(fn=cmd_explain)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError, OSError) as e:  # unreadable or unsupported lockfile
        print(f"reachscan: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
