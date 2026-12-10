"""E8: run the Action's entrypoint locally against the fixture repository (base and two pull-request branches) and
write results/action_demo.md.  Uses the recorded cache fixtures/cache, so it needs no network and no GitHub:
`REACHSCAN_DRY_RUN=1` writes the comment to a file instead of calling `gh`.

    PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/action_demo.py results/action_demo.md
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("entrypoint", ROOT / "action" / "entrypoint.py")
entrypoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entrypoint)


def git(repo: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def run_branch(repo: Path, tmp: Path, branch: str, fail_on: str = "reachable") -> dict:
    git(repo, "checkout", "-q", branch)
    event = tmp / f"event-{branch}.json"
    event.write_text(json.dumps({"pull_request": {"number": 1, "base": {"sha": git(repo, "rev-parse", "main")}}}))
    comment, sarif = tmp / f"comment-{branch}.md", tmp / f"{branch}.sarif"
    env = {"GITHUB_WORKSPACE": str(repo), "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event),
           "REACHSCAN_CACHE": str(ROOT / "fixtures" / "cache"), "INPUT_OFFLINE": "true", "INPUT_FAIL_ON": fail_on,
           "REACHSCAN_DRY_RUN": "1", "REACHSCAN_COMMENT_FILE": str(comment), "INPUT_SARIF_PATH": str(sarif),
           "GITHUB_OUTPUT": str(tmp / f"out-{branch}.txt")}
    load0 = os.getloadavg()[0]
    t0 = time.perf_counter()
    code = entrypoint.run(env)
    secs = time.perf_counter() - t0
    # the head scan again, only to count its alerts by label (the entrypoint writes SARIF, which has no unreachable alerts)
    from reachscan import cli
    args = cli.build_parser().parse_args(["scan", str(repo), "--cache-dir", env["REACHSCAN_CACHE"], "--offline"])
    head = cli.scan_tree(args, repo, True)[0]
    return {"branch": branch, "exit": code, "seconds": secs, "load": (load0, os.getloadavg()[0]),
            "labels": Counter(a["label"] for a in head["alerts"]), "comment": comment.read_text(),
            "sarif_results": len(json.loads(sarif.read_text())["runs"][0]["results"])}


def main(out: str) -> None:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        repo = tmp / "repo"
        subprocess.run(["sh", str(ROOT / "fixtures" / "make_fixture.sh"), str(repo)], check=True)
        rows = [run_branch(repo, tmp, "feature"), run_branch(repo, tmp, "pin-only")]
    md = ["# E8: the Action's entrypoint on the fixture repository", "",
          "Command: `PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/action_demo.py results/action_demo.md`. "
          "Base = `main` (depends on markupsafe only). Both branches add `jinja2==3.1.2`, which has 5 OSV advisory groups; "
          "`feature` also renders a template with the `attr` filter, `pin-only` never imports Jinja. "
          "Offline from the recorded cache `fixtures/cache`, dry run (the comment goes to a file, `gh` is not called). "
          "Seconds include the scan of the base commit in a temporary worktree and of the head.", "",
          "| branch | exit code | alerts in head (reachable / unknown / unreachable) | new reachable alerts listed | SARIF results | seconds | load average (start, end) |",
          "|---|---|---|---|---|---|---|"]
    for r in rows:
        c = r["labels"]
        listed = r["comment"].count("\n**GHSA") + r["comment"].startswith("**GHSA")
        md.append(f"| {r['branch']} | {r['exit']} | {c['reachable']} / {c['unknown']} / {c['unreachable']} | {listed} | "
                  f"{r['sarif_results']} | {r['seconds']:.1f} | {r['load'][0]:.1f}, {r['load'][1]:.1f} |")
    md += ["", "Comment the Action would post for `feature`:", "", "~~~markdown", rows[0]["comment"].rstrip(), "~~~", "",
           "Comment for `pin-only` (posted only if there is something new; here it is just the job summary line):", "",
           "~~~markdown", rows[1]["comment"].rstrip(), "~~~", ""]
    Path(out).write_text("\n".join(md))
    print("\n".join(md[:12]))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/action_demo.md")
