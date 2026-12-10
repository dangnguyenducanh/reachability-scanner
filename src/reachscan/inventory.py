"""Read exact pinned versions from requirements.txt, poetry.lock and uv.lock.

Only pins that a PyPI release can be looked up for are kept.  Everything else
(VCS, URL, local path, unpinned) lands in ``Inventory.skipped`` with a reason,
so the user sees what was not analysed.  Nothing here evaluates markers;
they are stored as text (SPEC 5.1).
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

KINDS = ("uv.lock", "poetry.lock", "requirements.txt")


def norm(name: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class Pkg:
    name: str
    version: str
    direct: bool | None  # None = the lockfile format cannot say
    lockfile: str
    line: int | None = None
    markers: str | None = None
    groups: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    optional: bool = False

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version, "direct": self.direct,
                "lockfile": self.lockfile, "line": self.line, "markers": self.markers,
                "groups": self.groups, "depends_on": self.depends_on}


@dataclass
class Skipped:
    text: str
    reason: str
    lockfile: str
    line: int | None = None

    def to_dict(self) -> dict:
        return {"text": self.text, "reason": self.reason, "lockfile": self.lockfile, "line": self.line}


@dataclass
class Inventory:
    packages: list[Pkg] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # e.g. extra index urls
    # requirements.txt only: `-c` pins and unpinned requirements, joined at the end (pip semantics:
    # a constraint pins a package only if some requirement asks for it)
    _constraints: dict[str, tuple[str, str, int]] = field(default_factory=dict, repr=False)
    _unpinned: list[tuple[Skipped, Requirement, str | None]] = field(default_factory=list, repr=False)

    def dependents(self) -> dict[str, set[str]]:
        """Reverse dependency map: name -> names that depend on it (used by the hazard rule)."""
        rev: dict[str, set[str]] = {}
        for p in self.packages:
            for d in p.depends_on:
                rev.setdefault(d, set()).add(p.name)
        return rev

    def to_dict(self) -> dict:
        return {"lockfiles": self.lockfiles,
                "packages": [p.to_dict() for p in self.packages],
                "skipped": [s.to_dict() for s in self.skipped],
                "notes": self.notes}


# ---------------------------------------------------------------- requirements.txt

_COMMENT = re.compile(r"(^|\s+)#.*$")
# options that may trail a requirement on the same logical line (--hash=..., --global-option=...)
_TRAILING_OPT = re.compile(r"\s+--[A-Za-z][\w-]*(=\S*)?.*$")
_PIN = re.compile(r"^(===?)\s*([^\s,;*]+)$")


def _logical_lines(text: str):
    """Yield (first physical line number, logical line) with `\\` continuations joined, like pip."""
    buf, start = [], 0
    for no, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = no
        if raw.endswith("\\"):
            buf.append(raw[:-1])
            continue
        buf.append(raw)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def _read_requirements(path: Path, inv: Inventory, seen: set[Path], group: str | None, root: Path) -> None:
    path = path.resolve()
    if path in seen:  # cycle guard: a file includes itself or an ancestor
        return
    seen.add(path)
    rel = _rel(path, root)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as e:
        inv.skipped.append(Skipped(str(path), f"unreadable include: {e.strerror}", rel))
        return
    for line_no, logical in _logical_lines(text):
        line = _COMMENT.sub("", logical).strip()
        if not line:
            continue
        # includes: -r file / --requirement=file / -c file / --constraint file
        m = re.match(r"^(-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)$", line)
        if m:
            sub_group = "constraint" if m.group(1) in ("-c", "--constraint") else group
            _read_requirements(path.parent / m.group(2), inv, seen, sub_group, root)
            continue
        m = re.match(r"^(-i|--index-url|--extra-index-url)(?:\s+|=)(\S+)$", line)
        if m:
            inv.notes.append(f"{rel}:{line_no}: {m.group(1)} {m.group(2)}")
            continue
        if line.startswith("-e ") or line.startswith("--editable"):
            inv.skipped.append(Skipped(line, "editable", rel, line_no))
            continue
        if line.startswith("-"):  # --no-binary, --pre, --find-links, ... change nothing about pins
            continue
        spec = _TRAILING_OPT.sub("", line).strip()
        if re.match(r"^(git|hg|svn|bzr)\+|^[a-z][a-z0-9+.-]*://|^(\.{1,2}/|/|~)", spec):
            inv.skipped.append(Skipped(spec, "vcs-url-or-path", rel, line_no))
            continue
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            inv.skipped.append(Skipped(spec, "unparseable", rel, line_no))
            continue
        if req.url:
            inv.skipped.append(Skipped(spec, "vcs-url-or-path", rel, line_no))
            continue
        specs = list(req.specifier)
        pin = _PIN.match(f"{specs[0].operator}{specs[0].version}") if len(specs) == 1 else None
        if not pin or "*" in specs[0].version:
            sk = Skipped(spec, "not-pinned", rel, line_no)
            inv.skipped.append(sk)
            inv._unpinned.append((sk, req, group))
            continue
        if group == "constraint":  # not installed by itself; remembered for _apply_constraints
            inv._constraints[norm(req.name)] = (pin.group(2), rel, line_no)
            continue
        inv.packages.append(Pkg(
            name=norm(req.name), version=pin.group(2), direct=None, lockfile=rel, line=line_no,
            markers=str(req.marker) if req.marker else None,
            groups=[group] if group else [],
        ))


def _apply_constraints(inv: Inventory) -> None:
    """A requirement without `==` that a `-c` file pins becomes a pin; constraint-only pins are dropped."""
    for sk, req, group in inv._unpinned:
        hit = inv._constraints.get(norm(req.name))
        if hit and req.specifier.contains(hit[0], prereleases=True):
            inv.skipped.remove(sk)
            inv.packages.append(Pkg(name=norm(req.name), version=hit[0], direct=None, lockfile=sk.lockfile,
                                    line=sk.line, markers=str(req.marker) if req.marker else None,
                                    groups=["constraint"]))
    unused = sorted(set(inv._constraints) - {norm(r.name) for _, r, _ in inv._unpinned} - {p.name for p in inv.packages})
    if unused:
        inv.notes.append("constraint pins ignored (no requirement installs them): " + ", ".join(unused))
    inv._constraints.clear()
    inv._unpinned.clear()


# ---------------------------------------------------------------- TOML locks

def _toml_package_lines(text: str) -> dict[tuple[str, str], int]:
    """(normalised name, version) -> line of its `name = ...` inside a [[package]] block."""
    out, in_pkg, name, line_of_name = {}, False, None, None
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s == "[[package]]":
            in_pkg, name, line_of_name = True, None, None
        elif s.startswith("[") and not s.startswith("[[package]]") and not s.startswith("[package."):
            in_pkg = False
        elif in_pkg:
            m = re.match(r'^name\s*=\s*"([^"]+)"', s)
            if m and name is None:
                name, line_of_name = norm(m.group(1)), no
            m = re.match(r'^version\s*=\s*"([^"]+)"', s)
            if m and name is not None and (name, m.group(1)) not in out:
                out[(name, m.group(1))] = line_of_name
    return out


def _or_markers(marks: list[str | None]) -> str | None:
    """A pin is conditional only if every edge that reaches it carries a marker."""
    if not marks or any(m is None for m in marks):
        return None
    uniq = sorted(set(marks))
    return uniq[0] if len(uniq) == 1 else " or ".join(f"({m})" for m in uniq)


def _dep_name(spec: str) -> str | None:
    try:
        return norm(Requirement(spec).name)
    except InvalidRequirement:
        return None


def _pyproject_direct(pyproject: Path) -> set[str] | None:
    if not pyproject.is_file():
        return None
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    names: set[str] = set()
    proj = data.get("project", {})
    for s in proj.get("dependencies", []):
        if (n := _dep_name(s)):
            names.add(n)
    for lst in proj.get("optional-dependencies", {}).values():
        names.update(n for s in lst if (n := _dep_name(s)))
    for lst in data.get("dependency-groups", {}).values():
        names.update(n for s in lst if isinstance(s, str) and (n := _dep_name(s)))
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for t in tables:
        names.update(norm(k) for k in t if k.lower() != "python")
    return names


def _read_poetry(path: Path, inv: Inventory, root: Path) -> None:
    rel = _rel(path, root)
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    lines = _toml_package_lines(text)
    direct = _pyproject_direct(path.parent / "pyproject.toml")
    pkgs = data.get("package", [])
    edge_markers: dict[str, list[str | None]] = {}
    for p in pkgs:
        for dep, spec in p.get("dependencies", {}).items():
            # a dependency can be listed several times (list of specs), each with its own marker
            for s in spec if isinstance(spec, list) else [spec]:
                edge_markers.setdefault(norm(dep), []).append(s.get("markers") if isinstance(s, dict) else None)
    for p in pkgs:
        name, version = norm(p["name"]), p["version"]
        src = p.get("source", {})
        stype = src.get("type")
        if stype in ("git", "directory", "url", "file"):
            inv.skipped.append(Skipped(f"{name}=={version}", f"source:{stype}", rel, lines.get((name, version))))
            continue
        if stype == "legacy" and "pypi.org" not in src.get("url", "") and "pypi.python.org" not in src.get("url", ""):
            inv.skipped.append(Skipped(f"{name}=={version}", f"private-index:{src.get('url', '')}", rel, lines.get((name, version))))
            continue
        marker = p.get("markers") if isinstance(p.get("markers"), str) else None
        if marker is None and name not in (direct or set()):
            marker = _or_markers(edge_markers.get(name, []))
        inv.packages.append(Pkg(
            name=name, version=version, lockfile=rel, line=lines.get((name, version)),
            direct=None if direct is None else name in direct,
            markers=marker, groups=list(p.get("groups", [])),
            depends_on=sorted(norm(d) for d in p.get("dependencies", {}) if d.lower() != "python"),
            optional=bool(p.get("optional", False)),
        ))


def _uv_dep_names(entries) -> list[str]:
    return [norm(e["name"]) for e in entries or []]


def _read_uv(path: Path, inv: Inventory, root: Path) -> None:
    rel = _rel(path, root)
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    lines = _toml_package_lines(text)
    pkgs = data.get("package", [])
    # local (non-registry) packages are the project itself or workspace members; the root is source "."
    local = [p for p in pkgs if set(p.get("source", {})) & {"editable", "virtual"}]
    roots = [p for p in local if p["source"].get("editable") == "." or p["source"].get("virtual") == "."] or local
    direct: set[str] = set()
    for r in roots:
        direct.update(_uv_dep_names(r.get("dependencies")))
        for lst in r.get("optional-dependencies", {}).values():
            direct.update(_uv_dep_names(lst))
        for lst in r.get("dev-dependencies", {}).values():
            direct.update(_uv_dep_names(lst))
    edge_markers: dict[str, list[str | None]] = {}
    for p in pkgs:
        groups = [p.get("dependencies", [])] + list(p.get("optional-dependencies", {}).values()) \
            + list(p.get("dev-dependencies", {}).values())
        for entries in groups:
            for e in entries:
                edge_markers.setdefault(norm(e["name"]), []).append(e.get("marker"))
    for p in pkgs:
        name, version = norm(p["name"]), p.get("version")
        src = p.get("source", {})
        line = lines.get((name, version)) if version else None
        if src.get("editable") == "." or src.get("virtual") == ".":
            continue  # the project itself is not a dependency
        if "registry" not in src or version is None:
            kind = next(iter(src), "unknown")
            inv.skipped.append(Skipped(f"{name}=={version}" if version else name, f"source:{kind}", rel, line))
            continue
        if "pypi.org" not in src["registry"] and "pythonhosted" not in src["registry"]:
            inv.skipped.append(Skipped(f"{name}=={version}", f"private-index:{src['registry']}", rel, line))
            continue
        deps = list(p.get("dependencies", []))
        # a package locked in several versions (a "fork") carries the markers it is valid under
        res = p.get("resolution-markers")
        inv.packages.append(Pkg(
            name=name, version=version, lockfile=rel, line=line, direct=name in direct,
            markers=(_or_markers(res) if res else _or_markers(edge_markers.get(name, []))),
            depends_on=sorted({norm(e["name"]) for e in deps}),
        ))


# ---------------------------------------------------------------- entry point

def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def kind_of(path: Path) -> str:
    n = path.name
    if n == "uv.lock":
        return "uv.lock"
    if n == "poetry.lock":
        return "poetry.lock"
    if n.endswith(".txt") or n.endswith(".in"):
        return "requirements.txt"
    raise ValueError(f"unsupported lockfile: {path}")


def find_lockfiles(project: Path) -> list[Path]:
    """Lockfiles at the root of a project, in the order of KINDS."""
    return [project / k for k in KINDS if (project / k).is_file()]


def read_inventory(lockfiles: list[Path], root: Path | None = None) -> Inventory:
    """Parse the given lockfiles into one Inventory (de-duplicated per lockfile, name and version)."""
    root = root or (lockfiles[0].parent if lockfiles else Path("."))
    inv = Inventory()
    for lf in lockfiles:
        before = len(inv.packages)
        kind = kind_of(lf)
        if kind == "requirements.txt":
            _read_requirements(lf, inv, set(), None, root)
            _apply_constraints(inv)
        elif kind == "poetry.lock":
            _read_poetry(lf, inv, root)
        else:
            _read_uv(lf, inv, root)
        inv.lockfiles.append(_rel(lf, root))
        # requirements files can pin the same package twice with different markers: keep each (name, version) once
        seen: set[tuple[str, str, str]] = set()
        kept = inv.packages[:before]
        for p in inv.packages[before:]:
            key = (p.lockfile, p.name, p.version)
            if key not in seen:
                seen.add(key)
                kept.append(p)
        inv.packages[:] = kept
    return inv
