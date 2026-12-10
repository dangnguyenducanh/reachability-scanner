"""Logic of the GitHub Action (action.yml calls it).  It also runs locally: everything comes from environment
variables, so a test can fake a pull-request event (tests/test_action.py).

Steps: scan the base commit of the pull request in a temporary git worktree, scan the head, write the head's SARIF,
list the alerts that are new and reachable, write the comment (and the job summary) and post it with `gh`.
Outside a pull request there is no base: every counted alert of the head is listed and nothing is posted.

Environment (set by GitHub, or by the test):
  GITHUB_WORKSPACE, GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_BASE_REF, GITHUB_STEP_SUMMARY, GITHUB_OUTPUT
  INPUT_LOCKFILE (comma separated, default: found automatically), INPUT_ENTRIES (prod|tests|library),
  INPUT_FAIL_ON (reachable|unknown|any|none), INPUT_COMMENT (true|false), INPUT_SARIF_PATH, INPUT_OFFLINE (true|false)
  REACHSCAN_CACHE (cache directory), REACHSCAN_DRY_RUN=1 (write the comment to REACHSCAN_COMMENT_FILE, never call gh)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from reachscan import cli, diffmode
from reachscan import report as rep


def _flag(env, name: str, default: bool) -> bool:
    return env.get(name, str(default)).strip().lower() in ("1", "true", "yes")


def base_ref(env) -> str | None:
    """The commit the pull request is compared with: the event's base sha, else the target branch."""
    if env.get("GITHUB_EVENT_NAME", "").startswith("pull_request"):
        try:
            event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
            return event["pull_request"]["base"]["sha"]
        except (KeyError, OSError, ValueError):
            if env.get("GITHUB_BASE_REF"):
                return f"origin/{env['GITHUB_BASE_REF']}"
    return None


def pr_number(env) -> int | None:
    if not env.get("GITHUB_EVENT_NAME", "").startswith("pull_request"):
        return None
    try:
        return int(json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())["pull_request"]["number"])
    except (KeyError, OSError, ValueError):
        return None


def run(env=os.environ) -> int:
    ws = Path(env.get("GITHUB_WORKSPACE", ".")).resolve()
    argv = ["scan", str(ws), "--entries", env.get("INPUT_ENTRIES") or "prod"]
    if env.get("REACHSCAN_CACHE"):
        argv += ["--cache-dir", env["REACHSCAN_CACHE"]]
    if _flag(env, "INPUT_OFFLINE", False):
        argv.append("--offline")
    for lf in filter(None, (x.strip() for x in (env.get("INPUT_LOCKFILE") or "").split(","))):
        argv += ["--lockfile", lf]
    args = cli.build_parser().parse_args(argv)
    fail_on = env.get("INPUT_FAIL_ON") or "reachable"
    include_unknown = fail_on in ("unknown", "any")

    # lockfile inputs are relative to the repository root, in both checkouts
    head = cli.scan_tree(args, ws, True)
    if isinstance(head, int):
        return head
    head_report = head[0]
    sarif = Path(env.get("INPUT_SARIF_PATH") or "reachscan.sarif")
    sarif = sarif if sarif.is_absolute() else ws / sarif
    sarif.write_text(json.dumps(rep.to_sarif(head_report), indent=2) + "\n")

    ref = base_ref(env)
    if ref:
        try:
            base = cli.base_report(ws, ref, args)
        except subprocess.CalledProcessError as e:
            print(f"reachscan: cannot check out the base commit {ref} ({e.stderr.strip()}); "
                  "the checkout step needs fetch-depth: 0", file=sys.stderr)
            return 2
        if isinstance(base, int):
            return base
    else:
        base = {"alerts": []}
    new = diffmode.new_alerts(base, head_report, include_unknown)
    text = diffmode.markdown(new, head_report, include_unknown)

    out = Path(env.get("REACHSCAN_COMMENT_FILE") or ws / "reachscan-comment.md")
    out.write_text(text)
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a") as f:
            f.write(f"new-alerts={len(new)}\nsarif={sarif}\n")
    print(text)

    number = pr_number(env)
    if new and number and _flag(env, "INPUT_COMMENT", True) and env.get("REACHSCAN_DRY_RUN") != "1":
        # GH_TOKEN is the job's GITHUB_TOKEN (needs pull-requests: write); gh is preinstalled on GitHub runners
        post = subprocess.run(["gh", "pr", "comment", str(number), "--body-file", str(out)],
                              capture_output=True, text=True, cwd=ws)
        if post.returncode:
            print(f"reachscan: could not post the comment: {post.stderr.strip()}", file=sys.stderr)
    return 1 if any(a["label"] in cli.fail_labels(fail_on) for a in new) else 0


if __name__ == "__main__":
    sys.exit(run())
