"""Command line: `reachscan inventory`, `scan`, `explain`, `diff`."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import diffmode
from . import report as rep
from .fixes import Fixes
from .inventory import find_lockfiles, read_inventory
from .osv import OfflineCacheMiss, Osv
from .sources import Sources


def _lockfiles(args, root: Path, in_root: bool = False) -> list[Path]:
    """`--lockfile` paths are taken as given (relative to the working directory).  With `in_root` (diff mode and the
    Action, where the same relative lockfile is read in two checkouts) a relative path is relative to `root`."""
    given = getattr(args, "lockfile", None)
    if given and in_root:
        given = [str(root / f) for f in given]
    files = [Path(f) for f in given] if given else find_lockfiles(root)
    if not files:
        raise ValueError(f"no uv.lock, poetry.lock or requirements.txt in {root}")
    return files


def _cache_dir(args) -> Path:
    return Path(args.cache_dir or os.environ.get("REACHSCAN_CACHE") or Path.home() / ".cache" / "reachscan")


def cmd_inventory(args) -> int:
    inv = read_inventory(_lockfiles(args, Path(args.path)), Path(args.path))
    if args.json:
        print(json.dumps(inv.to_dict(), indent=2))
    else:
        for p in inv.packages:
            d = {True: "direct", False: "transitive", None: "?"}[p.direct]
            print(f"{p.name}=={p.version}\t{d}\t{p.lockfile}:{p.line or '-'}" + (f"\t; {p.markers}" if p.markers else ""))
        for s in inv.skipped:
            print(f"skipped\t{s.text}\t{s.reason}\t{s.lockfile}:{s.line or '-'}", file=sys.stderr)
    return 0


def scan_tree(args, root: Path | None = None, in_root: bool = False) -> tuple[dict, list[dict]] | int:
    """Shared by `scan`, `explain`, `diff` and the Action.  Returns (report, alerts) or an exit code."""
    t0 = time.perf_counter()
    root = Path(root or args.path)
    inv = read_inventory(_lockfiles(args, root, in_root), root)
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
    return rep.build_report(str(root), inv, alerts, secs, entries, graph), alerts


def fail_labels(fail_on: str) -> set[str]:
    return {"none": set(), "any": {"reachable", "unknown", "not_applicable"},
            "unknown": {"reachable", "unknown"}, "reachable": {"reachable"}}[fail_on]


def cmd_scan(args) -> int:
    r = scan_tree(args)
    if isinstance(r, int):
        return r
    report, alerts = r
    if args.format == "json":
        text = rep.dumps(report)
    elif args.format == "table":
        text = rep.render_table(report, args.show_all)
    else:
        text = json.dumps(rep.to_sarif(report), indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n")
    else:
        print(text)
    return 1 if any(a["label"] in fail_labels(args.fail_on) for a in alerts) else 0


def cmd_explain(args) -> int:
    r = scan_tree(args)
    if isinstance(r, int):
        return r
    report, _alerts = r
    hits = [a for a in report["alerts"] if args.alert_id == a["id"] or args.alert_id in a["aliases"]]
    if not hits:
        print(f"reachscan: no alert {args.alert_id} in this project", file=sys.stderr)
        return 2
    print(rep.explain(report, hits))
    return 0


def base_report(repo: Path, ref: str, args) -> dict | int:
    """Scan the commit `ref` of the git repository `repo` in a temporary worktree.  A commit without any lockfile
    (the pull request adds the first one) has no alerts: an empty report, not an error."""
    with tempfile.TemporaryDirectory(prefix="reachscan-base-") as tmp:
        wt = Path(tmp) / "base"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", "--quiet", str(wt), ref],
                       check=True, capture_output=True, text=True)
        try:
            try:
                r = scan_tree(args, wt, True)
            except ValueError:
                return rep.build_report(str(wt), read_inventory([], wt), [], {})
            return r if isinstance(r, int) else r[0]
        finally:
            subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)], capture_output=True)


def _load(spec: str, args, repo: Path, is_base: bool) -> dict | int:
    p = Path(spec)
    if p.is_file():
        return json.loads(p.read_text())
    if is_base:
        try:
            return base_report(repo, spec, args)
        except subprocess.CalledProcessError as e:
            print(f"reachscan: cannot check out {spec!r}: {e.stderr.strip()}", file=sys.stderr)
            return 2
    r = scan_tree(args, p, True)
    return r if isinstance(r, int) else r[0]


def cmd_diff(args) -> int:
    head_dir = Path(args.head) if Path(args.head).is_dir() else Path(".")
    base = _load(args.base, args, head_dir, True)
    if isinstance(base, int):
        return base
    head = _load(args.head, args, head_dir, False)
    if isinstance(head, int):
        return head
    include = args.include_unknown or args.fail_on in ("unknown", "any")
    new = diffmode.new_alerts(base, head, include)
    print(json.dumps(new, indent=2) if args.format == "json" else diffmode.markdown(new, head, include))
    return 1 if any(a["label"] in fail_labels(args.fail_on) for a in new) else 0


def common(sc: argparse.ArgumentParser, path: bool = True) -> None:
    if path:
        sc.add_argument("path", nargs="?", default=".")
    else:
        sc.set_defaults(path=".")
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


def build_parser() -> argparse.ArgumentParser:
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
    df = sub.add_parser("diff", help="alerts in HEAD that are reachable and were not in BASE (for pull requests)")
    df.add_argument("--base", required=True, help="scan JSON file, or a git ref of the repository in HEAD")
    df.add_argument("--head", required=True, help="scan JSON file, or a project directory to scan")
    df.add_argument("--include-unknown", action="store_true")
    df.add_argument("--format", choices=["markdown", "json"], default="markdown")
    df.add_argument("--fail-on", choices=["reachable", "unknown", "any", "none"], default="reachable")
    common(df, path=False)
    df.set_defaults(fn=cmd_diff)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError, OSError) as e:  # unreadable or unsupported lockfile
        print(f"reachscan: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
