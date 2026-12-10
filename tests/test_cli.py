import json
import shutil
from pathlib import Path

from reachscan.cli import main
from reachscan.fixes import FixInfo

DATA = Path(__file__).parent / "data"


def project(tmp_path, text="jinja2==3.1.2\nmarkupsafe==2.1.3\n"):
    p = tmp_path / "proj"
    p.mkdir()
    (p / "requirements.txt").write_text(text)
    return p


def seeded_cache(tmp_path, with_fixes=True):
    """A cache that answers every request of the jinja2 scan offline (advisories recorded, fixes marked unmapped)."""
    c = tmp_path / "cache"
    (c / "osv" / "query").mkdir(parents=True)
    shutil.copytree(DATA / "osv" / "vulns", c / "osv" / "vulns")
    shutil.copy(DATA / "osv" / "jinja2@3.1.2.json", c / "osv" / "query")
    (c / "osv" / "query" / "markupsafe@2.1.3.json").write_text('{"ids": []}')
    if with_fixes:
        (c / "fixes").mkdir()
        for g in ("GHSA-cpwx-vrp4-4pq7", "GHSA-gmj6-6f8f-6699", "GHSA-h5c8-rqwp-cp95", "GHSA-h75v-3vvj-5mfj", "GHSA-q2x7-8rv6-6q7h"):
            (c / "fixes" / f"{g}.json").write_text(FixInfo(g, None, [], "no_ref").to_json())
    return c


def test_inventory_text_and_json(tmp_path, capsys):
    p = project(tmp_path)
    assert main(["inventory", str(p)]) == 0
    assert "jinja2==3.1.2" in capsys.readouterr().out
    assert main(["inventory", str(p), "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert [x["name"] for x in d["packages"]] == ["jinja2", "markupsafe"]


def test_no_lockfile_is_exit_2(tmp_path, capsys):
    assert main(["inventory", str(tmp_path)]) == 2
    assert "no uv.lock" in capsys.readouterr().err


def test_scan_json_offline_from_cache(tmp_path, capsys):
    p, c = project(tmp_path), seeded_cache(tmp_path)
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--format", "json"]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["schema"] == 1 and r["tool"]["name"] == "reachscan" and len(r["alerts"]) == 5
    a = next(x for x in r["alerts"] if x["id"] == "GHSA-cpwx-vrp4-4pq7")
    assert a["label"] == "unknown" and a["basis"] == "not-yet-analysed"
    assert a["mapping"]["unmapped_reason"] == "no_ref" and a["package"] == "jinja2" and "PYSEC-2026-1471" in a["aliases"]
    assert {"id", "aliases", "package", "version", "severity", "fixed_versions", "label", "basis", "symbols", "mapping",
            "witness", "hazards"} <= set(a)


def test_exit_codes(tmp_path, capsys):
    p = project(tmp_path)
    assert main(["scan", str(p), "--cache-dir", str(tmp_path / "empty"), "--offline"]) == 3     # cache miss
    capsys.readouterr()
    c = seeded_cache(tmp_path)
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--fail-on", "none"]) == 0
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--fail-on", "unknown"]) == 1
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--fail-on", "reachable"]) == 0
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--format", "sarif"]) == 2


def test_scan_table_and_output_file(tmp_path, capsys):
    p, c = project(tmp_path), seeded_cache(tmp_path)
    out = tmp_path / "o.txt"
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--output", str(out)]) == 0
    assert "GHSA-cpwx-vrp4-4pq7" in out.read_text() and "unmapped (no_ref)" in out.read_text()


def test_malware_advisory_is_not_applicable_and_never_fetched(tmp_path, capsys):
    c = tmp_path / "cache"
    (c / "osv" / "query").mkdir(parents=True)
    (c / "osv" / "vulns").mkdir()
    (c / "osv" / "query" / "evil@1.0.json").write_text('{"ids": ["MAL-2024-1"]}')
    (c / "osv" / "vulns" / "MAL-2024-1.json").write_text('{"id": "MAL-2024-1", "summary": "malicious package", "aliases": []}')
    p = project(tmp_path, "evil==1.0\n")
    assert main(["scan", str(p), "--cache-dir", str(c), "--offline", "--format", "json", "--fail-on", "any"]) == 1
    a = json.loads(capsys.readouterr().out)["alerts"][0]
    assert (a["label"], a["basis"]) == ("not_applicable", "malware") and a["mapping"]["tier"] is None
