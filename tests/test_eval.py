"""Unit tests of the evaluation helpers: they decide every number in the README, so each rule gets a case that fails if it breaks."""

import gzip
import json
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

import evaluate as ev  # noqa: E402
import truth as tr  # noqa: E402
import ground_truth as gt  # noqa: E402
import scan_corpus as sc  # noqa: E402
import select_repos as sel  # noqa: E402
from reachscan.symbols import function_spans, parse  # noqa: E402


def test_wilson_interval_known_values():
    lo, hi = ev.wilson(8, 10)
    assert (round(lo, 3), round(hi, 3)) == (0.49, 0.943)     # standard textbook value for 8/10
    assert ev.wilson(0, 0)[0] != ev.wilson(0, 0)[0]          # NaN for an empty sample, not a crash or 0


def test_body_lines_skip_def_decorator_and_docstring():
    src = textwrap.dedent('''\
        @deco
        def f(x):
            """doc"""
            y = x + 1
            if y:
                return y
        ''')
    fn = function_spans(parse(src))[0].node
    assert tr.body_lines(fn) == {4, 5, 6}          # not 1 (decorator), 2 (def), 3 (docstring)


def _truth(tmp_path, monkeypatch, lines, sha=None, src="def f():\n    return 1\n\ndef g():\n    return 2\n"):
    """A fake repository with one installed module `pkg.mod` in the package cache and given executed lines."""
    monkeypatch.setattr(tr, "DATA", tmp_path / "data")
    monkeypatch.setattr(tr, "PKGSRC", tmp_path / "pkgsrc")
    dest = tmp_path / "pkgsrc" / "pkg" / "1.0"
    (dest / "pkg").mkdir(parents=True, exist_ok=True)
    (dest / "pkg" / "__init__.py").write_text("")
    (dest / "pkg" / "mod.py").write_text(src)
    (dest / ".manifest.json").write_text(json.dumps({"roots": ["."], "layout": "wheel"}))
    import hashlib
    real = hashlib.sha256(src.encode()).hexdigest()[:16]
    out = tmp_path / "data" / "gt" / "r"
    out.mkdir(parents=True, exist_ok=True)
    with gzip.open(out / "executed.json.gz", "wt") as f:
        json.dump({"lines": {"site:pkg/mod.py": lines} if lines is not None else {}, "sha": {"site:pkg/mod.py": sha or real}}, f)
    return tr.Truth("r")


def test_symbol_executed_only_when_a_body_line_ran(tmp_path, monkeypatch):
    t = _truth(tmp_path, monkeypatch, [1, 2, 4])            # lines 1 and 4 are the `def` lines (run at import), 2 is f's body
    f = {"module": "pkg.mod", "qualname": "f", "kind": "function"}
    g = {"module": "pkg.mod", "qualname": "g", "kind": "function"}
    assert t.symbol("pkg", "1.0", f) == "executed"
    assert t.symbol("pkg", "1.0", g) == "not_executed"      # only its def line ran: defining a function is not calling it


def test_symbol_module_never_loaded_is_not_executed_and_changed_file_is_flagged(tmp_path, monkeypatch):
    t = _truth(tmp_path, monkeypatch, None)
    assert t.symbol("pkg", "1.0", {"module": "pkg.mod", "qualname": "f", "kind": "function"}) == "not_executed"
    t = _truth(tmp_path, monkeypatch, [2], sha="0" * 16)   # the file the tests ran is not the unpacked wheel
    assert t.symbol("pkg", "1.0", {"module": "pkg.mod", "qualname": "f", "kind": "function"}) == "file_mismatch"


def test_match_groups_joins_through_aliases_and_each_group_once():
    mine = [{"id": "GHSA-1", "aliases": ["CVE-1"], "package": "a", "version": "1"},
            {"id": "GHSA-2", "aliases": [], "package": "a", "version": "1"}]
    theirs = [{"name": "a", "version": "1", "ids": ["CVE-1", "PYSEC-1"]}, {"name": "a", "version": "1", "ids": ["GHSA-2"]},
              {"name": "a", "version": "1", "ids": ["GHSA-9"]}]
    m, left = ev.match_groups(mine, theirs)
    assert m == {0: 0, 1: 1} and left == {2}


def test_symbol_ablations_change_the_symbol_set_only_as_named():
    base = [{"id": "x", "package": "p", "version": "1", "mapping": {"tier": "T3", "broad_fix": False},
             "symbols": [{"kind": "function", "confidence": "verified"}, {"kind": "function", "confidence": "name-only"},
                         {"kind": "module", "confidence": "module-only"}]},
            {"id": "y", "package": "p", "version": "1", "mapping": {"tier": "T1", "broad_fix": True},
             "symbols": [{"kind": "function", "confidence": "verified"}]}]
    n = lambda a: [len(x["symbols"]) for x in a]  # noqa: E731
    assert n(sc.with_symbols(base, "loose", "all")) == [3, 1]
    assert n(sc.with_symbols(base, "verified", "all")) == [1, 1]
    assert n(sc.with_symbols(base, "nomodule", "all")) == [2, 1]
    assert n(sc.with_symbols(base, "nobroad", "all")) == [3, 0]
    assert n(sc.with_symbols(base, "loose", "T1")) == [0, 1]          # T3 alert loses its symbols under tiers=T1
    assert n(sc.with_symbols(base, "loose", "T1+T2")) == [0, 1]
    assert n(base) == [3, 1]                                          # the input is not modified


def test_rank_is_stable_and_salted():
    assert sel.rank_key("a/b") == sel.rank_key("a/b") != sel.rank_key("a/c")
    import hashlib
    assert sel.rank_key("a/b") == hashlib.sha256(b"reachscan-2026-12a/b").hexdigest()


def test_choose_lock_prefers_root_then_format_order():
    assert sel.choose_lock(["backend/uv.lock", "requirements.txt"]) == "requirements.txt"
    assert sel.choose_lock(["requirements.txt", "uv.lock", "poetry.lock"]) == "uv.lock"
    assert sel.choose_lock([]) is None


@pytest.mark.parametrize("spec,ok", [(">=3.9", True), (">=3.9,<3.12", False), ("^3.10", True), ("<3.12", False), (None, True)])
def test_python_312_filter(spec, ok):
    text = None if spec is None else f'[project]\nrequires-python = "{spec}"\n'
    assert sel.py312_ok(text) is ok


def test_count_tests_counts_methods_and_async_and_ignores_syntax_errors():
    assert sel.count_tests("def test_a(): pass\nclass T:\n    def test_b(self): pass\nasync def test_c(): pass\ndef helper(): pass") == 3
    assert sel.count_tests("def (") == 0


def test_write_pins_drops_marker_false_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text('a==1.0\nb==2.0 ; sys_platform == "win32"\nc==3.0 ; python_version >= "3.8"\n')
    lines, total = gt.write_pins("x/y", "requirements.txt", tmp_path, tmp_path / "pins.txt")
    assert lines == ["a==1.0", "c==3.0"] and total == 3          # the windows-only pin is not installed in the Linux container


def test_heavy_wheels_are_recognised():
    assert gt.HEAVY.match("torch==2.5.1") and gt.HEAVY.match("nvidia-cudnn-cu12==9.1") and not gt.HEAVY.match("torchaudio-nope==1")
    assert not gt.HEAVY.match("requests==2.31.0")


def test_dependency_function_soundness_counts_executed_functions_the_graph_missed(tmp_path, monkeypatch):
    t = _truth(tmp_path, monkeypatch, [2, 5])           # the bodies of both f (line 2) and g (line 5) ran

    class CG:
        firm = {("pkg.mod", "f")}
        weak = {("pkg.mod", "f")}

    r = tr.dependency_functions(t, [("pkg", "1.0")], CG)
    assert (r["executed"], r["reached_firm"], r["reached_firm_or_weak"]) == (2, 1, 1)
    assert r["missed"] == [["pkg", "1.0", "pkg.mod", "g", False]]     # g ran in a test but no edge leads to it


def test_test_runner_packages_are_left_out_of_the_ground_truth():
    from evaluate import HARNESS
    assert all(HARNESS.match(n) for n in ("pytest", "pytest-cov", "pytest-asyncio", "pluggy", "coverage", "iniconfig"))
    assert not any(HARNESS.match(n) for n in ("requests", "pytesseract", "urllib3", "pypdf"))
