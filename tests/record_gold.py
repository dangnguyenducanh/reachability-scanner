"""Record the offline bundles for tests/test_gold.py (needs network and the OSV dump once).

    python tests/record_gold.py

For each advisory in tests/data/gold_symbols.json: the fix commit info (hunks and old-side
sources, from reachscan.fixes), the module list of the installed distribution and the source of
each module a fix file maps to.  Bundles are gzip JSON in tests/data/gold/.  The EXPECTED symbols
are not touched by this script: they were written by hand in gold_symbols.json.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from mapping_coverage import groups_of, load_dump  # noqa: E402
from reachscan.fixes import Fixes  # noqa: E402
from reachscan.inventory import Pkg  # noqa: E402
from reachscan.sources import Sources, module_files  # noqa: E402
from reachscan.symbols import repo_path_to_module  # noqa: E402


def main() -> None:
    gold = json.loads((ROOT / "tests/data/gold_symbols.json").read_text())["advisories"]
    dump = sorted((ROOT / "data/osv").glob("pypi-all-*.zip"))[-1]
    groups = {(g.package, g.id): g for g in groups_of(load_dump(dump))}
    fixes, sources = Fixes(ROOT / "data"), Sources(ROOT / "data")
    out = ROOT / "tests/data/gold"
    out.mkdir(parents=True, exist_ok=True)
    for e in gold:
        g = groups[(e["package"], e["id"])]
        fix = fixes.find(g)
        dest = sources.fetch(Pkg(e["package"], e["version"], None, "gold"))
        mods = module_files(dest)
        installed = {}
        for c in fix.commits:
            for fc in c.files:
                m = repo_path_to_module(fc.path, mods)
                if m:
                    installed[mods[m]] = (dest / mods[m]).read_text(errors="replace")
        bundle = {"id": e["id"], "fix": json.loads(fix.to_json()), "modules": mods, "installed": installed}
        with gzip.open(out / f"{e['id']}.json.gz", "wt", compresslevel=9) as f:
            json.dump(bundle, f)
        print(e["id"], fix.tier, len(installed), "installed files", flush=True)


if __name__ == "__main__":
    main()
