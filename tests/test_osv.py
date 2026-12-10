import io
import json
import urllib.error
from pathlib import Path

import pytest

from reachscan import osv as osvmod
from reachscan.inventory import Pkg
from reachscan.osv import OfflineCacheMiss, Osv, group_records

DATA = Path(__file__).parent / "data" / "osv"
JINJA = Pkg("jinja2", "3.1.2", None, "requirements.txt")


class FakeOsv:
    """Replaces urllib.request.urlopen: serves the recorded jinja2 answers and counts requests."""

    def __init__(self, pages=None, fail_first=0):
        self.calls = []
        self.pages = pages          # optional: scripted querybatch answers
        self.fail_first = fail_first

    def __call__(self, req, timeout=0):
        self.calls.append((req.get_method(), req.full_url))
        if self.fail_first:
            self.fail_first -= 1
            raise urllib.error.HTTPError(req.full_url, 503, "busy", {}, None)
        if req.full_url.endswith("/querybatch"):
            body = json.loads(req.data)
            if self.pages is not None:
                out = self.pages.pop(0)(body)
            else:
                ids = json.loads((DATA / "jinja2@3.1.2.json").read_text())["ids"]
                out = {"results": [{"vulns": [{"id": i} for i in ids]} for _ in body["queries"]]}
        else:
            out = json.loads((DATA / "vulns" / (req.full_url.rsplit("/", 1)[1] + ".json")).read_text())
        return _Resp(out)


class _Resp(io.BytesIO):
    def __init__(self, obj):
        super().__init__(json.dumps(obj).encode())

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def fake(monkeypatch):
    f = FakeOsv()
    monkeypatch.setattr(osvmod.urllib.request, "urlopen", f)
    return f


def test_second_identical_run_makes_zero_http_requests(tmp_path, fake):
    first = Osv(tmp_path)
    a1 = first.alerts([JINJA])
    assert first.http_requests == 1 + 10 and len(fake.calls) == 11       # one querybatch + one GET per id
    second = Osv(tmp_path)
    a2 = second.alerts([JINJA])
    assert second.http_requests == 0 and len(fake.calls) == 11           # nothing new on the wire
    assert [g.id for g in a1] == [g.id for g in a2]


def test_refresh_ignores_the_cache(tmp_path, fake):
    Osv(tmp_path).alerts([JINJA])
    n = len(fake.calls)
    Osv(tmp_path, refresh=True).alerts([JINJA])
    assert len(fake.calls) == 2 * n


def test_offline_miss_raises_and_offline_hit_works(tmp_path, fake):
    with pytest.raises(OfflineCacheMiss):
        Osv(tmp_path, offline=True).alerts([JINJA])
    assert fake.calls == []
    Osv(tmp_path).alerts([JINJA])
    assert len(Osv(tmp_path, offline=True).alerts([JINJA])) == 5


def test_alias_grouping_every_raw_id_in_exactly_one_group(tmp_path, fake):
    groups = Osv(tmp_path).alerts([JINJA])
    ids = json.loads((DATA / "jinja2@3.1.2.json").read_text())["ids"]
    seen = [i for g in groups for i in g.ids]
    assert sorted(seen) == sorted(ids) and len(seen) == len(set(seen))   # a partition of the 10 raw ids
    assert len(groups) == 5
    g = next(g for g in groups if g.id == "GHSA-cpwx-vrp4-4pq7")
    assert set(g.ids) == {"GHSA-cpwx-vrp4-4pq7", "PYSEC-2026-1471"} and "CVE-2025-27516" in g.aliases
    assert g.fixed_versions and g.package == "jinja2" and g.severity


def test_group_id_prefers_ghsa_then_pysec_then_cve():
    def rec(i, aliases):
        return {"id": i, "aliases": aliases, "summary": "s"}
    g = group_records("p", "1", [rec("PYSEC-1", ["CVE-1"]), rec("OSV-9", ["CVE-1"])])
    assert [x.id for x in g] == ["PYSEC-1"]                             # merged through the shared CVE, PYSEC wins over CVE
    g = group_records("p", "1", [rec("PYSEC-1", ["CVE-1", "GHSA-a"])])
    assert g[0].id == "GHSA-a"
    g = group_records("p", "1", [rec("OSV-2", []), rec("OSV-1", [])])
    assert [x.id for x in g] == ["OSV-1", "OSV-2"]                      # no preferred prefix: lexicographic id per group


def test_withdrawn_dropped_and_malware_kept():
    g = group_records("p", "1", [{"id": "GHSA-x", "withdrawn": "2024-01-01T00:00:00Z"}, {"id": "MAL-2024-1", "summary": "m"}])
    assert len(g) == 1 and g[0].malware


def test_pagination_follows_next_page_token(tmp_path, monkeypatch):
    seen_tokens = []

    def page1(body):
        return {"results": [{"vulns": [{"id": "GHSA-cpwx-vrp4-4pq7"}], "next_page_token": "T"}]}

    def page2(body):
        seen_tokens.append(body["queries"][0].get("page_token"))
        return {"results": [{"vulns": [{"id": "PYSEC-2026-1471"}]}]}
    f = FakeOsv(pages=[page1, page2])
    monkeypatch.setattr(osvmod.urllib.request, "urlopen", f)
    found = Osv(tmp_path).query([JINJA])
    assert found[("jinja2", "3.1.2")] == ["GHSA-cpwx-vrp4-4pq7", "PYSEC-2026-1471"] and seen_tokens == ["T"]


def test_batches_of_500(tmp_path, monkeypatch):
    sizes = []

    def page(body):
        sizes.append(len(body["queries"]))
        return {"results": [{} for _ in body["queries"]]}
    monkeypatch.setattr(osvmod.urllib.request, "urlopen", FakeOsv(pages=[page, page, page]))
    pk = [Pkg(f"p{i}", "1.0", None, "r") for i in range(1100)]
    Osv(tmp_path).query(pk)
    assert sizes == [500, 500, 100]


def test_transient_5xx_is_retried(tmp_path, monkeypatch):
    f = FakeOsv(fail_first=2)
    monkeypatch.setattr(osvmod.urllib.request, "urlopen", f)
    slept = []
    Osv(tmp_path, sleep=slept.append).query([JINJA])
    assert slept == [1, 2] and len(f.calls) == 3
