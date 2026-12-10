"""Gold set: the symbols reachscan extracts from recorded fix commits equal the ones I read off the diffs by hand.

Acceptance (SPEC M2): at least 90 % of the advisories reproduce their expected symbol set exactly.
The bundles in tests/data/gold/ were recorded by tests/record_gold.py; the expectations in
tests/data/gold_symbols.json were written from the diffs, not from the extractor's output.
"""
import gzip
import json
from pathlib import Path

import pytest

from reachscan.fixes import FixInfo
from reachscan.symbols import extract

DATA = Path(__file__).parent / "data"
GOLD = json.loads((DATA / "gold_symbols.json").read_text())["advisories"]


def run(entry):
    with gzip.open(DATA / "gold" / f"{entry['id']}.json.gz", "rt") as f:
        b = json.load(f)
    fix = FixInfo.from_json(json.dumps(b["fix"]))
    res = extract(fix, b["modules"], lambda rel: b["installed"].get(rel))
    return {f"{s.module}:{s.qualname}" for s in res.symbols}, res


def test_symbol_missing_is_reported_with_a_reason():
    e = next(g for g in GOLD if g.get("expected_reason"))
    got, res = run(e)
    assert got == set() and res.reason == e["expected_reason"]


def test_gold_has_at_least_20_advisories():
    assert len(GOLD) >= 20


def test_gold_exact_match_rate():
    bad = []
    for e in GOLD:
        got, _ = run(e)
        want = set(e["expected"])
        if got != want:
            bad.append((e["id"], sorted(want - got), sorted(got - want)))
    rate = 1 - len(bad) / len(GOLD)
    msg = "\n".join(f"{i}: missing {m} unexpected {u}" for i, m, u in bad)
    assert rate >= 0.9, f"{len(GOLD) - len(bad)}/{len(GOLD)} exact\n{msg}"
    print(f"gold exact match: {len(GOLD) - len(bad)}/{len(GOLD)}\n{msg}")


@pytest.mark.parametrize("entry", [e for e in GOLD if e.get("import_only")], ids=lambda e: e["id"])
def test_import_only_flag(entry):
    _, res = run(entry)
    flagged = {f"{s.module}:{s.qualname}" for s in res.symbols if s.import_only}
    assert flagged == set(entry["import_only"])
