from pathlib import Path

import pytest

from reachscan.inventory import find_lockfiles, norm, read_inventory

FX = Path(__file__).parent / "data" / "lockfiles"


def inv(name, file=None):
    d = FX / name
    return read_inventory([d / file] if file else find_lockfiles(d), d)


def pins(i):
    return {(p.name, p.version) for p in i.packages}


def test_norm_pep503():
    assert norm("Flask_Cors") == "flask-cors" and norm("zope.interface") == "zope-interface"


# ---- requirements.txt -------------------------------------------------------------
def test_req_basic_pins_extras_markers_comments():
    i = inv("req_basic")
    assert pins(i) == {("jinja2", "3.1.2"), ("requests", "2.31.0"), ("pyyaml", "5.3.1"),
                       ("colorama", "0.4.6"), ("flask-cors", "3.0.9")}
    by = {p.name: p for p in i.packages}
    assert by["requests"].markers == 'python_version >= "3.8"'          # extras dropped from the name, marker kept as text
    assert by["colorama"].markers == 'sys_platform == "win32"'
    assert by["jinja2"].markers is None and by["jinja2"].line == 4      # inline comment stripped, 1-based line
    assert all(p.direct is None for p in i.packages)                     # a flat file cannot say


def test_req_basic_skips_are_listed_with_reasons():
    i = inv("req_basic")
    reasons = {s.text: s.reason for s in i.skipped}
    assert reasons["git+https://github.com/example/private-lib.git@v1.2.0#egg=private-lib"] == "vcs-url-or-path"
    assert reasons["https://example.invalid/pkgs/thing-1.0.tar.gz"] == "vcs-url-or-path"
    assert reasons["urllib3>=1.26"] == "not-pinned" and reasons["numpy"] == "not-pinned"
    assert reasons["-e ."] == "editable" and reasons["./local/pkg"] == "vcs-url-or-path"
    assert any("example.invalid/simple" in n for n in i.notes)           # extra index is surfaced, not dropped


def test_req_hashes_and_continuations():
    i = inv("req_hashes")
    assert pins(i) == {("certifi", "2023.7.22"), ("idna", "3.4"), ("requests", "2.30.0"), ("urllib3", "1.26.5")}
    by = {p.name: p for p in i.packages}
    assert by["certifi"].line == 4 and by["requests"].line == 10         # line of the first physical line
    assert by["urllib3"].markers == 'python_version < "3.12"'            # marker survives a following --hash
    assert i.skipped == []


def test_req_includes_follow_r_and_survive_a_cycle():
    i = inv("req_includes")
    assert ("markupsafe", "2.1.3") in pins(i) and ("pytest", "7.4.0") in pins(i) and ("pillow", "9.0.0") in pins(i)
    assert len(pins(i)) == len(i.packages)                               # base.txt includes requirements.txt: no duplicates
    files = {p.name: p.lockfile for p in i.packages}
    assert files["pytest"] == "dev/extra.txt" and files["django"] == "base.txt"


def test_req_constraints_pin_only_what_a_requirement_asks_for():
    i = inv("req_includes")
    assert ("requests", "2.31.0") in pins(i)                             # `requests>=2.0` + constraint pin
    assert not any(p.name == "urllib3" for p in i.packages)              # constraint-only pin is not installed
    assert any("urllib3" in n for n in i.notes)
    assert not any(s.text == "requests>=2.0" for s in i.skipped)


def test_missing_include_is_reported_not_raised(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r nope.txt\nfoo==1.0\n")
    i = read_inventory([tmp_path / "requirements.txt"])
    assert pins(i) == {("foo", "1.0")} and i.skipped[0].reason.startswith("unreadable include")


def test_wildcard_and_range_are_not_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1.*\nb>=1,<2\nc===1.0.0+local\n")
    i = read_inventory([tmp_path / "requirements.txt"])
    assert pins(i) == {("c", "1.0.0+local")} and {s.text for s in i.skipped} == {"a==1.*", "b>=1,<2"}


# ---- poetry.lock ---------------------------------------------------------------------
def test_poetry_basic_direct_and_transitive():
    i = inv("poetry_basic")
    by = {p.name: p for p in i.packages}
    assert by["jinja2"].version == "3.1.2" and by["jinja2"].direct is True
    assert by["pytest"].direct is True                                   # [tool.poetry.dev-dependencies]
    assert by["markupsafe"].direct is False and by["markupsafe"].depends_on == []
    assert "markupsafe" in by["jinja2"].depends_on and "urllib3" in by["requests"].depends_on
    assert by["jinja2"].line and by["jinja2"].lockfile == "poetry.lock"


def test_poetry_groups_pep621_and_group_tables():
    by = {p.name: p for p in inv("poetry_groups").packages}
    assert by["flask"].direct and by["werkzeug"].direct                  # [project].dependencies
    assert by["pyyaml"].direct and by["pyyaml"].markers == 'extra == "yaml"'
    assert by["black"].direct and by["black"].groups == ["dev"]          # [tool.poetry.group.dev.dependencies]
    assert by["click"].direct is False


def test_poetry_markers_and_optional():
    by = {p.name: p for p in inv("poetry_markers").packages}
    assert by["colorama"].markers == 'sys_platform == "win32"'
    assert by["pillow"].optional and by["urllib3"].markers is None


def test_poetry_without_pyproject_has_unknown_direct(tmp_path):
    (tmp_path / "poetry.lock").write_text((FX / "poetry_basic" / "poetry.lock").read_text())
    i = read_inventory([tmp_path / "poetry.lock"])
    assert all(p.direct is None for p in i.packages)


def test_poetry_git_and_private_source_are_skipped(tmp_path):
    (tmp_path / "poetry.lock").write_text('''[[package]]
name = "a"
version = "1.0"
[package.source]
type = "git"
url = "https://x/a.git"
[[package]]
name = "b"
version = "2.0"
[package.source]
type = "legacy"
url = "https://private.example/simple"
[[package]]
name = "c"
version = "3.0"
[package.source]
type = "legacy"
url = "https://pypi.org/simple"
''')
    i = read_inventory([tmp_path / "poetry.lock"])
    assert pins(i) == {("c", "3.0")} and {s.reason.split(":")[0] for s in i.skipped} == {"source", "private-index"}


# ---- uv.lock ---------------------------------------------------------------------------
def test_uv_basic_root_is_not_a_package_and_directness():
    i = inv("uv_basic")
    by = {}
    for p in i.packages:
        by.setdefault(p.name, []).append(p)
    assert "demo-uv-basic" not in by
    assert by["jinja2"][0].direct and by["requests"][0].direct
    assert by["pytest"][0].direct                                        # [dependency-groups] dev
    assert by["markupsafe"][0].direct is False and by["markupsafe"][0].line


def test_uv_fork_versions_carry_their_resolution_markers():
    idna = [p for p in inv("uv_basic").packages if p.name == "idna"]
    assert {p.markers for p in idna} == {"python_full_version < '3.10'", "python_full_version >= '3.10'"}
    assert len({p.version for p in idna}) == 2


def test_uv_markers_from_edges_and_extras():
    by = {p.name: p for p in inv("uv_markers").packages}
    assert by["colorama"].markers == "sys_platform == 'win32'" and by["colorama"].direct
    assert by["importlib-metadata"].markers == "python_full_version < '3.10'"
    assert by["pillow"].direct and by["pillow"].markers is None          # optional-dependencies count as direct
    assert by["zipp"].direct is False and by["zipp"].depends_on == []


def test_uv_local_and_git_sources_are_skipped():
    i = inv("uv_sources")
    assert pins(i) == {("idna", "3.4"), ("markupsafe", "2.1.3"), ("pyyaml", "5.4.1")}
    assert {s.text: s.reason for s in i.skipped} == {"localpkg==0.0.1": "source:editable", "vendored==0.0.1": "source:directory",
                                                     "fromgit==1.0.0": "source:git"}


def test_dependents_reverse_map():
    rev = inv("poetry_basic").dependents()
    assert rev["markupsafe"] == {"jinja2"}


def test_find_lockfiles_order_and_unsupported(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1\n")
    (tmp_path / "uv.lock").write_text("")
    assert [p.name for p in find_lockfiles(tmp_path)] == ["uv.lock", "requirements.txt"]
    with pytest.raises(ValueError):
        read_inventory([tmp_path / "Pipfile.lock"])


def test_direct_url_requirement_is_skipped(tmp_path):
    (tmp_path / "requirements.txt").write_text("foo @ https://example.invalid/foo-1.0.tar.gz\nbar==2.0\n")
    i = read_inventory([tmp_path / "requirements.txt"])
    assert pins(i) == {("bar", "2.0")} and i.skipped[0].reason == "vcs-url-or-path"
