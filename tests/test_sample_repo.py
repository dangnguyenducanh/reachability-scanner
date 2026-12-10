"""End to end on the two sample projects under fixtures/ with the real jinja2 3.1.2 sources and the real fix
commit of GHSA-cpwx-vrp4-4pq7.  They need the local cache `data/` (OSV answers, fix commits, unpacked wheels), which
a scan of `fixtures/` fills (`reachscan scan fixtures/sample-repo --cache-dir data`); without it the tests are skipped."""
import json
from pathlib import Path

import pytest

from reachscan.cli import main

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "data"
pytestmark = pytest.mark.skipif(not (CACHE / "pkgsrc" / "jinja2" / "3.1.2").is_dir() or not (CACHE / "fixes" / "GHSA-cpwx-vrp4-4pq7.json").is_file(),
                                reason="cache data/ is not filled (run a scan of fixtures/sample-repo first)")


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
