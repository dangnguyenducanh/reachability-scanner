"""Fetch the frozen corpus: shallow checkouts of the accepted repositories at the commits in corpus/repos.json.

    python eval/fetch_corpus.py [--dest DIR] [OWNER/NAME ...]      # default: all accepted, into data/corpus/checkout

`eval/select_repos.py probe` resolves the *current* HEAD of every candidate, so running the selection again builds a
different corpus.  To rerun the evaluation on the corpus of the results, use this script, then
`python eval/ground_truth.py OWNER/NAME` per repository (it reads the commit from corpus/pool_ranked.json) and
`python eval/scan_corpus.py`.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ground_truth import rid                   # noqa: E402
from select_repos import ROOT, checkout        # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default=str(ROOT / "data" / "corpus" / "checkout"))
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    rows = [r for r in json.loads((ROOT / "corpus" / "repos.json").read_text()) if r["status"] == "accepted"]
    failed = 0
    for r in rows:
        if args.names and r["full_name"] not in args.names:
            continue
        ok = checkout(r["full_name"], r["commit"], Path(args.dest) / rid(r["full_name"]))
        print(("ok     " if ok else "FAILED ") + f"{r['full_name']} {r['commit'][:12]}", flush=True)
        failed += not ok
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
