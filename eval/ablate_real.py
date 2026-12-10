"""Effect of the hazard rule and of weak edges on the labels of real projects (previews E6).

    python eval/ablate_real.py results/ablation_step2.csv data/scan-repos/beets data/scan-repos/poetry

One cold fill of a cache per project, then offline runs with `--hazards default|off|strict` and
`--weak unknown|reachable|dropped`.  Labels only; the timing numbers live in timing_step2.csv.
"""
from __future__ import annotations

import collections
import csv
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from reachscan import cli  # noqa: E402

VARIANTS = [("default", "default", "unknown"), ("hazards_off", "off", "unknown"), ("hazards_strict", "strict", "unknown"),
            ("weak_as_reachable", "default", "reachable"), ("weak_dropped", "default", "dropped")]


def main(out: Path, projects: list[Path]) -> None:
    rows = []
    for p in projects:
        cache = ROOT / "data" / "timing-cache" / ("ablate-" + p.name)
        shutil.rmtree(cache, ignore_errors=True)
        for i, (name, hz, weak) in enumerate(VARIANTS):
            with tempfile.NamedTemporaryFile(suffix=".json") as f:
                argv = ["scan", str(p), "--format", "json", "--output", f.name, "--cache-dir", str(cache),
                        "--hazards", hz, "--weak", weak] + (["--offline"] if i else [])
                cli.main(argv)
                rep = json.loads(Path(f.name).read_text())
            c = collections.Counter(a["label"] for a in rep["alerts"])
            rows.append({"project": p.name, "variant": name, "alerts": len(rep["alerts"]), **{k: c[k] for k in
                         ("reachable", "unknown", "unreachable", "not_applicable")}})
            print(rows[-1], flush=True)
        shutil.rmtree(cache, ignore_errors=True)
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(Path(sys.argv[1]), [Path(a) for a in sys.argv[2:]])
