"""Cost of the coverage tracer cores (SPEC 5.9.3): the same offline test run plain, with the default core, and with COVERAGE_CORE=sysmon.

    python eval/coverage_core.py results/coverage_core.csv OWNER/NAME [OWNER/NAME ...]   # entries from corpus/pool_ranked.json or the test entry

Pinned to cores 5-7 like every container; load average recorded.  Rule from the spec: use sysmon if the default core makes a run
more than 3x slower than plain pytest.
"""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
import ground_truth as gt  # noqa: E402


def entry(name: str) -> dict:
    pool = {e["full_name"]: e for e in json.loads((ROOT / "corpus" / "pool_ranked.json").read_text())} if (ROOT / "corpus" / "pool_ranked.json").exists() else {}
    return pool.get(name) or {"full_name": name, "lock": "poetry.lock"}


def main(out: Path, names: list[str]) -> None:
    rows = []
    for name in names:
        e = entry(name)
        id_ = gt.rid(name)
        checkout = gt.DATA / "corpus" / "checkout" / id_
        pins, _ = gt.write_pins(name, e["lock"], checkout, gt.DATA / "venvs" / f"{id_}.pins.txt") if (gt.DATA / "venvs").exists() else ([], 0)
        gt.install(id_, pins)
        gt.fake_dist_info(id_, checkout / Path(e["lock"]).parent)
        for label, core, cov in (("plain pytest", None, False), ("coverage default core", None, True), ("coverage sysmon", "sysmon", True)):
            r = gt.run_tests(id_, checkout, core, coverage=cov, sub=str(Path(e["lock"]).parent))
            rows.append({"repo": name, "run": label, "wall_s": r["wall_s"], "passed": r["passed"], "failed": r["failed"], "timed_out": r["timed_out"],
                         "load_average": r["load_start"]})
            print(rows[-1], flush=True)
        gt.cleanup(id_)
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:])
