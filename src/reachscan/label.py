"""Label every alert reachable / unknown / unreachable / not_applicable (SPEC 5.8, D7).

Two rules decide everything:
  * `reachable` needs a path of firm edges from an entry point to the vulnerable symbol (or, for a module-level
    symbol, an import of its module).
  * `unreachable` is only said when no path exists even with weak edges and no hazard (code loaded or looked up by
    a run-time string) could bridge the gap.  Anything in between is `unknown`, and `unknown` is never hidden.
"""
from __future__ import annotations

from dataclasses import dataclass

from packaging.markers import Marker

from .callgraph import MODULE, CallGraph, Node, Program
from .inventory import Inventory

# The environment pins are assumed to be installed into (SPEC 5.1): CPython 3.12 on Linux x86-64.
TARGET_ENV = {"python_version": "3.12", "python_full_version": "3.12.8", "implementation_name": "cpython",
              "implementation_version": "3.12.8", "platform_python_implementation": "CPython", "sys_platform": "linux",
              "platform_system": "Linux", "platform_machine": "x86_64", "os_name": "posix",
              "platform_release": "", "platform_version": ""}


def installed(markers: str | None) -> bool:
    """False only when the environment marker is certainly false for the target.  A marker that mentions
    `extra` is treated as installed (the lockfile cannot say whether the extra was requested)."""
    if not markers or "extra" in markers:
        return True
    try:
        return Marker(markers).evaluate(TARGET_ENV)
    except Exception:  # a marker I cannot parse must not suppress an alert
        return True


# `default` is the rule of SPEC 5.8.  `off` and `strict` bound it from both sides (E6).  `imported-only` and `direct-only`
# narrow only the *generic* project-code hazards (a name nobody can predict: unknown-argument import, eval/exec/compile) to
# packages that some module already imports, or that the project depends on directly; they are experiments of E6, not the default.
HAZARD_MODES = ("default", "off", "strict", "imported-only", "direct-only")


@dataclass
class _Haz:
    node: Node
    dist: str | None
    kind: str
    detail: str | None


class Labeller:
    def __init__(self, inv: Inventory, prog: Program, cg: CallGraph, unavailable: dict[str, str],
                 weak: str = "unknown", hazards: str = "default"):
        assert weak in ("unknown", "reachable", "dropped") and hazards in HAZARD_MODES
        self.inv, self.prog, self.cg, self.unavailable = inv, prog, cg, unavailable
        self.weak_mode, self.haz_mode = weak, hazards
        self.pkg = {(p.name, p.version): p for p in inv.packages}
        self.direct = {p.name: p.direct for p in inv.packages}      # True / False / None (flat requirements: cannot say)
        self.dependents = inv.dependents()
        self.hazards: list[_Haz] = []     # over firm-reached nodes only: a weak edge is a guess, not a proof of execution
        self.mega: list[tuple[Node, str]] = []
        for n in cg.firm:
            facts = cg.an._facts.get(n)
            if facts is None:
                continue
            dist = prog.files[n[0]].dist if n[0] in prog.files else None
            self.hazards += [_Haz(n, dist, k, d) for k, d in facts.hazards]
            self.mega += [(n, m) for m in facts.mega]
        self.reached_dists: dict[str | None, bool] = {}
        for n in cg.weak:
            if n[1] == MODULE and n[0] in prog.files:
                self.reached_dists[prog.files[n[0]].dist] = True
        self.errors_reached = {prog.files[m].dist for (m, q) in cg.weak if q == MODULE and m in prog.errors}

    def _relevant_hazards(self, dist: str, func_names: set[str], reached: bool) -> list[_Haz]:
        """Hazards that could bridge the gap to this distribution.  A dynamic *lookup* (getattr, globals()[x]) only
        finds objects that are already loaded: if no module of the distribution is imported it cannot reach it.
        Loading code (H1, eval/exec/compile) can."""
        if self.haz_mode == "off":
            return []
        region = {dist} | set(self.dependents.get(dist, ()))
        tops = {m.split(".")[0] for m in self.prog.dist_modules.get(dist, ())}
        groups = self.prog.dist_groups.get(dist, set())
        out = []
        for h in self.hazards:
            in_region = self.haz_mode == "strict" or h.dist is None or h.dist in region
            if h.kind == "H2" and h.detail == "lookup" and not reached and self.haz_mode != "strict":
                continue
            ok = in_region if h.kind == "H2" else self._h1_relevant(h.detail or "", tops, groups, in_region)
            if self.haz_mode == "strict":
                ok = True
            generic = (h.kind == "H2" and h.detail == "code") or (h.kind == "H1" and (h.detail or "").endswith(":*"))
            if ok and generic and h.dist is None:
                if self.haz_mode == "imported-only" and not reached:
                    ok = False
                if self.haz_mode == "direct-only" and self.direct.get(dist) is False:
                    ok = False
            if ok:
                out.append(h)
        for n, name in self.mega:       # H3: an unresolved call to a method with the vulnerable method's name
            if name in func_names:
                out.append(_Haz(n, None, "H3", name))
        return out

    @staticmethod
    def _h1_relevant(detail: str, tops: set[str], groups: set[str], in_region: bool) -> bool:
        """H1 = code is loaded by a name computed at run time.  What is known about the name decides:
        a complete constant names its target, a known prefix narrows it, an unknown name could be anything."""
        sub, _, arg = detail.partition(":")
        if sub == "scan":
            return in_region
        if sub == "entry":            # plugins registered under an entry-point group: only if this distribution registers one
            return bool(groups) and (arg == "*" or arg in groups)
        if sub == "import":
            return in_region if arg == "*" else arg.split(".")[0] in tops
        if sub == "import-prefix":
            if "." in arg:
                return arg.split(".")[0] in tops
            return any(t.startswith(arg) for t in tops)
        return in_region

    def label(self, a: dict) -> None:
        if a["label"] == "not_applicable":
            return
        pkg = self.pkg[(a["package"], a["version"])]
        if not installed(pkg.markers):
            a.update(label="unreachable", basis="not-installed")
            return
        dist = pkg.name
        if dist in self.unavailable:
            a.update(label="unknown", basis="source-unavailable")
            a["mapping"]["unmapped_reason"] = a["mapping"]["unmapped_reason"] or f"source_unavailable: {self.unavailable[dist]}"
            return
        if self.cg.exceeded:
            a.update(label="unknown", basis="budget")
            return
        if dist in self.errors_reached:
            a.update(label="unknown", basis="parse-error")
            return
        syms = a["symbols"]
        funcs = {n for s in syms if s["kind"] == "function" for n in [(s["module"], s["qualname"])]}
        mods = {(s["module"], MODULE) for s in syms if s["kind"] == "module"}
        names = {q.rsplit(".", 1)[-1] for _m, q in funcs}
        reached = self.reached_dists.get(dist, False)
        haz = self._relevant_hazards(dist, names, reached)

        def unknown(basis: str, **kw) -> None:
            a.update(label="unknown", basis=basis)
            a["hazards"] = [{"kind": h.kind, "where": f"{h.node[0]}:{h.node[1]}", "detail": h.detail} for h in haz[:5]]

        if not funcs and not mods:                   # mapping failed: only package-level reasoning is possible
            h12 = [h for h in haz if h.kind in ("H1", "H2")]
            if not reached and not h12:
                a.update(label="unreachable", basis="package-not-imported")
            elif not reached:
                haz = h12
                unknown(f"hazard:{h12[0].kind}")
            else:
                unknown("unmapped-imported")
            return
        hit = next((n for n in sorted(funcs) if n in self.cg.firm), None)
        if hit:
            a.update(label="reachable", basis="symbol-path", witness=self.cg.witness(hit))
            return
        mhit = next((n for n in sorted(mods) if n in self.cg.firm), None)
        if mhit:           # importing a module is weak proof of exposure (confidence module-only), but it is a firm fact
            a.update(label="reachable", basis="module-imported", witness=self.cg.witness(mhit))
            return
        if self.weak_mode != "dropped":
            whit = next((n for n in sorted(funcs | mods) if n in self.cg.weak), None)
            if whit:
                basis = "symbol-weak-path"
                if self.weak_mode == "reachable":
                    a.update(label="reachable", basis=basis, witness=self.cg.witness(whit, weak=True))
                else:
                    unknown(basis)
                    a["witness"] = self.cg.witness(whit, weak=True)
                return
        if haz:
            unknown(f"hazard:{haz[0].kind}")
            return
        if not reached:
            a.update(label="unreachable", basis="package-not-imported")
        else:
            a.update(label="unreachable", basis="no-path")


def label_alerts(alerts: list[dict], inv: Inventory, prog: Program, cg: CallGraph, unavailable: dict[str, str],
                 weak: str = "unknown", hazards: str = "default") -> None:
    lab = Labeller(inv, prog, cg, unavailable, weak, hazards)
    for a in alerts:
        lab.label(a)
