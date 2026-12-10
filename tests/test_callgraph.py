"""Engine-level checks that the .case micro-benchmark cannot express: node naming, cycles, budgets, knobs."""
from pathlib import Path

import pytest

from reachscan.callgraph import MODULE, CallGraph, Program
from reachscan.entrypoints import find_entries, project_modules
from reachscan.inventory import Inventory, Pkg
from reachscan.label import installed, label_alerts
from reachscan.symbols import function_spans, parse

from test_callgraph_cases import DEFAULT_DIST, run_case

ROOT = Path(__file__).resolve().parent.parent


def build(tmp: Path, proj: dict[str, str], dist: dict[str, str] | None = None, entry="app:main", dist_name="vulnlib"):
    for rel, text in proj.items():
        (tmp / "proj" / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / "proj" / rel).write_text(text)
    prog = Program()
    prog.add(project_modules(tmp / "proj"), None)
    mods = {}
    for rel, text in (dist if dist is not None else {k[len("dist/"):]: v for k, v in DEFAULT_DIST.items()}).items():
        if not rel.startswith(f"{dist_name}/"):         # files are given relative to the distribution's package
            rel = f"{dist_name}/{rel}"
        f = tmp / "dist" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        parts = list(Path(rel).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        mods[".".join(parts)] = f
    prog.add(mods, dist_name)
    e = find_entries(prog, tmp / "proj", "prod", [entry])
    prog.closure(sorted({m for m, _ in e.nodes}))
    cg = CallGraph(prog)
    cg.run(e.nodes)
    return prog, cg


def alert(symbols, package="vulnlib", **kw):
    return {"id": "X", "package": package, "version": "1.0", "label": "unknown", "basis": "x", "symbols": symbols,
            "mapping": {"unmapped_reason": None}, "witness": [], "hazards": [], **kw}


DANGER = [{"module": "vulnlib.core", "qualname": "danger", "kind": "function", "confidence": "verified"}]
INV = Inventory(packages=[Pkg("vulnlib", "1.0", True, "requirements.txt")])


TRICKY = '''
import os
if os.name:
    def a(): pass
else:
    def a(): pass
class K:
    class Inner:
        def deep(self): pass
    @property
    def p(self): return 1
    @p.setter
    def p(self, v): pass
    async def am(self):
        def nested(): pass
        class Local:
            def m(self): pass
def top():
    def inner(): pass
try:
    def guarded(): pass
except Exception:
    pass
'''


def test_node_names_match_the_symbol_extractor():
    """A vulnerable symbol (symbols.py) must name exactly the node the call graph has (callgraph.py)."""
    from reachscan.callgraph import Module, ModFile
    tree = parse(TRICKY)
    m = Module(Program(), "t", ModFile(Path("t.py"), None, False), tree, False)
    assert set(m.funcs) == {sp.qualname for sp in function_spans(tree)}
    assert {"K.Inner.deep", "K.p", "K.am", "top", "guarded", "a"} <= set(m.funcs)
    assert "nested" not in "".join(m.funcs) and "K.am.Local.m" not in m.funcs


@pytest.mark.skipif(not (ROOT / "data/pkgsrc/jinja2/3.1.2").is_dir(), reason="jinja2 sources not cached")
def test_node_names_match_on_real_sources():
    from reachscan.callgraph import Module, ModFile
    n = 0
    for f in sorted((ROOT / "data/pkgsrc/jinja2/3.1.2").rglob("*.py")):
        tree = parse(f.read_text())
        m = Module(Program(), "x", ModFile(f, None, f.name == "__init__.py"), tree, False)
        assert set(m.funcs) == {sp.qualname for sp in function_spans(tree)}, f
        n += len(m.funcs)
    assert n > 300


def test_cyclic_reexports_and_bases_terminate(tmp_path):
    prog, cg = build(tmp_path, {"app.py": "from vulnlib import danger\n\nclass A(B):\n    pass\n\nclass B(A):\n    pass\n\ndef main():\n    danger()\n    A().go()\n"},
                     {"__init__.py": "from .a import danger\n", "a.py": "from .b import danger\n", "b.py": "from .a import danger\n",
                      "core.py": "def danger():\n    return 1\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {})
    assert a["label"] == "unreachable"      # the cycle never reaches a definition: nothing resolves, nothing hangs


def test_witness_is_a_real_path(tmp_path):
    prog, cg = build(tmp_path, {"app.py": "from vulnlib.api import handle\n\ndef main():\n    handle()\n"},
                     {"__init__.py": "", "api.py": "from .core import danger\n\ndef handle():\n    danger()\n",
                      "core.py": "def danger():\n    return 1\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {})
    assert a["label"] == "reachable"
    assert a["witness"] == ["app:main", "vulnlib.api:handle", "vulnlib.core:danger"]
    for x, y in zip(a["witness"], a["witness"][1:]):          # every step is an edge of the graph
        mx, _, qx = x.partition(":")
        my, _, qy = y.partition(":")
        assert (my, qy) in cg.an.expand((mx, qx)).edges


def test_firm_path_wins_over_weak(tmp_path):
    prog, cg = build(tmp_path, {"app.py": "from vulnlib.core import Engine\n\ndef main(x):\n    Engine().danger_method()\n    x.danger_method()\n"})
    a = alert([{"module": "vulnlib.core", "qualname": "Engine.danger_method", "kind": "function", "confidence": "verified"}])
    label_alerts([a], INV, prog, cg, {})
    assert (a["label"], a["basis"]) == ("reachable", "symbol-path")


WEAK_ONLY = {"app.py": "import vulnlib.core\n\ndef main(x):\n    x.danger_method()\n"}
ENGINE = [{"module": "vulnlib.core", "qualname": "Engine.danger_method", "kind": "function", "confidence": "verified"}]


@pytest.mark.parametrize("weak,expect", [("unknown", "unknown"), ("reachable", "reachable"), ("dropped", "unreachable")])
def test_weak_edge_knob(tmp_path, weak, expect):
    prog, cg = build(tmp_path, WEAK_ONLY)
    a = alert(ENGINE)
    label_alerts([a], INV, prog, cg, {}, weak=weak)
    assert a["label"] == expect


@pytest.mark.parametrize("mode,expect", [("default", "unknown"), ("off", "unreachable")])
def test_hazard_knob(tmp_path, mode, expect):
    prog, cg = build(tmp_path, {"app.py": "import vulnlib.core\n\ndef main(n):\n    return getattr(vulnlib.core, n)\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {}, hazards=mode)
    assert a["label"] == expect


GENERIC = {"app.py": "def main(name):\n    import importlib\n    return importlib.import_module(name)\n"}


@pytest.mark.parametrize("mode,direct,expect", [("default", True, "unknown"), ("default", False, "unknown"),
                                                 ("imported-only", True, "unreachable"),     # the distribution is never imported
                                                 ("direct-only", True, "unknown"), ("direct-only", False, "unreachable"),
                                                 ("direct-only", None, "unknown")])         # a flat requirements file cannot say: stay safe
def test_narrowed_hazard_modes_only_touch_generic_project_hazards(tmp_path, mode, direct, expect):
    prog, cg = build(tmp_path, GENERIC)
    a = alert(DANGER)
    inv = Inventory(packages=[Pkg("vulnlib", "1.0", direct, "uv.lock")])
    label_alerts([a], inv, prog, cg, {}, hazards=mode)
    assert a["label"] == expect


def test_narrowed_modes_keep_a_hazard_that_names_the_package(tmp_path):
    prog, cg = build(tmp_path, {"app.py": "def main():\n    import importlib\n    return importlib.import_module('vulnlib.core')\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {}, hazards="imported-only")
    assert a["label"] != "unreachable"      # a constant that names the distribution is not "generic": it stays


def test_unavailable_source_and_marker_and_parse_error(tmp_path):
    prog, cg = build(tmp_path, {"app.py": "import vulnlib.core\n\ndef main():\n    return 1\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {"vulnlib": "no wheel"})
    assert (a["label"], a["basis"]) == ("unknown", "source-unavailable")      # we could not look: never "unreachable"
    inv = Inventory(packages=[Pkg("vulnlib", "1.0", True, "uv.lock", markers="python_version < '3.8'")])
    b = alert(DANGER)
    label_alerts([b], inv, prog, cg, {})
    assert (b["label"], b["basis"]) == ("unreachable", "not-installed")
    prog2, cg2 = build(tmp_path / "bad", {"app.py": "import vulnlib.core\n\ndef main():\n    return 1\n"},
                       {"__init__.py": "", "core.py": "def danger(:\n"})
    c = alert(DANGER)
    label_alerts([c], INV, prog2, cg2, {})
    assert (c["label"], c["basis"]) == ("unknown", "parse-error")           # a file I cannot parse is not "no path"


def test_budget_makes_everything_unknown(tmp_path):
    prog, _ = build(tmp_path, {"app.py": "from vulnlib.core import danger\n\ndef main():\n    return 1\n"})
    cg = CallGraph(prog, max_edges=0)
    cg.run([("app", "main"), ("app", MODULE)])
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {})
    assert (a["label"], a["basis"]) == ("unknown", "budget") and cg.exceeded


@pytest.mark.parametrize("marker,ok", [(None, True), ("python_version < '3.8'", False), ("sys_platform == 'win32'", False),
                                       ("sys_platform == 'linux' and python_version >= '3.9'", True),
                                       ("extra == 'dev'", True), ("this is not a marker", True)])
def test_marker_evaluation(marker, ok):
    assert installed(marker) is ok


def test_unresolved_names_never_create_edges_to_unrelated_functions(tmp_path):
    """A local variable that shadows an imported function must not resolve to it."""
    prog, cg = build(tmp_path, {"app.py": "from vulnlib.core import danger\n\ndef main(danger=None):\n    danger()\n"})
    a = alert(DANGER)
    label_alerts([a], INV, prog, cg, {})
    assert a["label"] == "unreachable"


# ---- termination: found on real corpus repositories (a class attribute that aliases itself; numerical code with many reassignments)
SELF_ALIAS = {"app.py": "from vulnlib.core import Engine\n\nclass B:\n    m = B.m\n\ndef main():\n    B().m()\n    Engine()\n"}


def test_class_attribute_that_aliases_itself_terminates(tmp_path):
    prog, cg = build(tmp_path, SELF_ALIAS)
    assert not cg.an.recursion_errors            # the cycle is cut, not caught by the RecursionError net
    assert ("app", "main") in cg.firm


def test_recursion_error_becomes_a_hazard_not_a_crash(tmp_path, monkeypatch):
    from reachscan import callgraph
    prog = None
    orig = callgraph.Analyzer.stmts
    def boom(self, body, ctx, prefix, main=False):
        if ctx.func is not None and ctx.func.qualname == "main":
            raise RecursionError
        return orig(self, body, ctx, prefix, main)
    monkeypatch.setattr(callgraph.Analyzer, "stmts", boom)
    prog, cg = build(tmp_path, {"app.py": "def main():\n    pass\n"})
    assert cg.an.recursion_errors == [("app", "main")]
    assert ("H2", "code") in cg.an._facts[("app", "main")].hazards


def test_time_budget_stops_inside_a_node():
    from reachscan.callgraph import Analyzer, BudgetExceeded
    an = Analyzer(Program())
    an.deadline = 0.0                            # long past
    an._work = 1023                              # the clock is read when the count reaches a multiple of 1024
    with pytest.raises(BudgetExceeded):
        an._cached("mod", ("m", "x"), lambda: ())


def test_reusing_cut_cycle_results_keeps_the_micro_benchmark(monkeypatch, tmp_path):
    """FAST_AFTER = 0 switches the per-node reuse on everywhere: no case may change its label."""
    from reachscan import callgraph
    monkeypatch.setattr(callgraph, "FAST_AFTER", 0)
    from test_callgraph_cases import CASES, parse_case
    bad = []
    for i, case in enumerate(CASES):
        head, _ = parse_case(case)
        alert, _ = run_case(case, tmp_path / str(i))
        if alert["label"] != head["expect"]:
            bad.append((case.stem, alert["label"], head["expect"]))
    assert not bad
