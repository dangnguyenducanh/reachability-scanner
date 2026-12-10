"""SARIF output validated against the official 2.1.0 schema (tests/data/sarif-schema-2.1.0.json)."""
import copy
import json
from pathlib import Path

import jsonschema
import pytest

from reachscan.cli import main
from reachscan.report import to_sarif

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())
CACHE = ROOT / "fixtures" / "cache"


def scan(name, capsys):
    assert main(["scan", str(ROOT / "fixtures" / name), "--cache-dir", str(CACHE), "--offline", "--format", "json", "--show-all"]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.fixture
def sample(capsys):
    return scan("sample-repo", capsys)


def validate(doc):
    jsonschema.Draft4Validator(SCHEMA).validate(doc)


def test_sample_repo_sarif_validates_and_has_the_reachable_alert(sample):
    doc = to_sarif(sample)
    validate(doc)
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "reachscan"
    by_id = {r["ruleId"]: r for r in run["results"]}
    r = by_id["GHSA-cpwx-vrp4-4pq7"]
    assert r["level"] == "error" and r["properties"]["label"] == "reachable"
    assert r["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "requirements.txt"}, "region": {"startLine": 1}}
    assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == "GHSA-cpwx-vrp4-4pq7"
    # unknown alerts are warnings, never dropped
    assert {x["level"] for x in run["results"] if x["properties"]["label"] == "unknown"} == {"warning"}


def test_code_flow_has_real_project_file_and_line(sample):
    r = next(x for x in to_sarif(sample)["runs"][0]["results"] if x["ruleId"] == "GHSA-cpwx-vrp4-4pq7")
    frames = r["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [f["location"]["message"]["text"] for f in frames][0] == "sample_app.cli:<module>"
    first = frames[0]["location"]["physicalLocation"]
    assert first["artifactLocation"]["uri"] == "src/sample_app/cli.py" and first["region"]["startLine"] == 1
    # the last frame is the vulnerable function: path inside the unpacked wheel, line of its `def`
    last = frames[-1]["location"]
    assert last["physicalLocation"]["artifactLocation"]["uri"] == "jinja2/filters.py"
    src = (CACHE / "pkgsrc" / "jinja2" / "3.1.2" / "jinja2" / "filters.py").read_text().splitlines()
    assert src[last["physicalLocation"]["region"]["startLine"] - 1].startswith("def do_attr(")
    assert last["properties"] == {"package": "jinja2"}


def test_unreachable_alerts_are_not_results(capsys):
    doc = to_sarif(scan("sample-repo-unused", capsys))
    validate(doc)
    assert doc["runs"][0]["results"] == [] and doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_schema_rejects_a_broken_document(sample):
    """The validator is not vacuous: a wrong level and a missing version are refused."""
    doc = to_sarif(sample)
    bad = copy.deepcopy(doc)
    bad["runs"][0]["results"][0]["level"] = "fatal"
    with pytest.raises(jsonschema.ValidationError):
        validate(bad)
    del doc["version"]
    with pytest.raises(jsonschema.ValidationError):
        validate(doc)


def test_cli_writes_sarif_file(tmp_path, capsys):
    out = tmp_path / "r.sarif"
    assert main(["scan", str(ROOT / "fixtures" / "sample-repo"), "--cache-dir", str(CACHE), "--offline",
                 "--format", "sarif", "--output", str(out), "--fail-on", "reachable"]) == 1
    validate(json.loads(out.read_text()))
