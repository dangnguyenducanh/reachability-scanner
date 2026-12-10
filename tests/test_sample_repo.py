"""End to end on the two sample projects under fixtures/ with the real jinja2 3.1.2 sources and the real fix
commits of its advisories.  `fixtures/cache` is a recorded cache (OSV answers, fix commits, unpacked wheels), so the
tests need no network."""
import json
from pathlib import Path

from reachscan.cli import main

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "fixtures" / "cache"


def scan(name: str, capsys) -> dict:
    assert main(["scan", str(ROOT / "fixtures" / name), "--cache-dir", str(CACHE), "--offline", "--format", "json", "--show-all"]) == 0
    return json.loads(capsys.readouterr().out)


def test_function_that_renders_a_template_reaches_do_attr(capsys):
    r = scan("sample-repo", capsys)
    a = next(x for x in r["alerts"] if x["id"] == "GHSA-cpwx-vrp4-4pq7")
    assert (a["label"], a["basis"]) == ("reachable", "symbol-path")
    assert a["symbols"][0]["module"] == "jinja2.filters" and a["symbols"][0]["qualname"] == "do_attr"
    # the shortest path is through imports: jinja2.filters lists do_attr in its DEFAULT_FILTERS table, so the function
    # is "address taken" as soon as jinja2 is imported (DESIGN.md, registries)
    assert a["witness"][0].startswith("sample_app.cli:") and a["witness"][-1] == "jinja2.filters:do_attr"
    assert "jinja2.filters:<module>" in a["witness"]


def test_project_that_never_imports_jinja_gets_package_not_imported(capsys):
    r = scan("sample-repo-unused", capsys)
    assert len(r["alerts"]) >= 5
    assert {(a["label"], a["basis"]) for a in r["alerts"]} == {("unreachable", "package-not-imported")}
