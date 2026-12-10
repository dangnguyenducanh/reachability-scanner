import subprocess

import pytest

from reachscan.fixes import Fixes, candidates, github_repo, skip_path
from reachscan.osv import AlertGroup, OfflineCacheMiss
from reachscan.symbols import extract

SHA = "0123456789abcdef0123456789abcdef01234567"


def group(refs, affected=None, pkg="jinja2", gid="GHSA-x"):
    rec = {"id": gid, "references": refs, "affected": affected or []}
    return AlertGroup(id=gid, package=pkg, version="1", ids=[gid], aliases=[], summary="", severity=None,
                      fixed_versions=[], references=refs, records=[rec])


def test_github_repo_forms():
    assert github_repo("https://github.com/pallets/jinja") == "pallets/jinja"
    assert github_repo("https://github.com/pallets/jinja.git") == "pallets/jinja"
    assert github_repo("git@github.com:pallets/jinja.git") == "pallets/jinja"
    assert github_repo("https://gitlab.com/a/b") is None


def test_skip_path():
    for p in ("tests/test_x.py", "src/pkg/tests/helper.py", "docs/conf.py", "test_a.py", "pkg/a_test.py",
              "conftest.py", "setup.py", "examples/demo.py", "benchmarks/b.py"):
        assert skip_path(p), p
    for p in ("src/pkg/testing_utils.py", "pkg/contest.py", "pkg/latest.py"):
        assert not skip_path(p), p


def test_t1_git_range_and_t2_fix_reference():
    aff = [{"ranges": [{"type": "GIT", "repo": "https://github.com/pallets/jinja", "events": [{"introduced": "0"}, {"fixed": SHA}]}]}]
    c = candidates(group([], aff))
    assert c.t1 == [("pallets/jinja", SHA)] and c.t2 == []
    c = candidates(group([{"type": "FIX", "url": f"https://github.com/psf/requests/commit/{SHA[:9]}"}]))
    assert c.t2 == [("psf/requests", SHA[:9])]                                # FIX refs from any repo, abbreviated sha kept
    c = candidates(group([{"type": "FIX", "url": f"https://github.com/o/r/pull/9/commits/{SHA}"}]))
    assert c.t2 == [("o/r", SHA)]


def test_web_reference_needs_a_repo_that_looks_like_the_package():
    own = {"type": "PACKAGE", "url": "https://github.com/pallets/jinja"}
    web = lambda repo: {"type": "WEB", "url": f"https://github.com/{repo}/commit/{SHA}"}  # noqa: E731
    assert candidates(group([web("someone/else")])).rejected_web == 1       # unrelated repo: ambiguous
    assert candidates(group([web("someone/else")])).t2 == []
    assert candidates(group([own, web("pallets/jinja")])).t2 == [("pallets/jinja", SHA)]   # named by the record itself
    assert candidates(group([web("pallets/Jinja2")], pkg="jinja2")).t2 == [("pallets/Jinja2", SHA)]  # repo name == package


def test_pr_and_non_github_references():
    c = candidates(group([{"type": "FIX", "url": "https://github.com/o/r/pull/123"},
                          {"type": "WEB", "url": "https://github.com/o/r/pull/123/files"}]))
    assert c.t3 == [("o/r", 123)]
    c = candidates(group([{"type": "FIX", "url": f"https://gitlab.com/o/r/-/commit/{SHA}"}]))
    assert c.non_github and not (c.t1 or c.t2 or c.t3)


def run(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x", "GIT_COMMITTER_NAME": "a",
                        "GIT_COMMITTER_EMAIL": "a@x", "PATH": "/usr/bin:/bin", "HOME": str(cwd)})


@pytest.fixture
def local_repo(tmp_path):
    """A local "remote" for o/r with two commits; the fix commit changes one function, one test and one doc file."""
    d = tmp_path / "remotes" / "o" / "r"
    d.mkdir(parents=True)
    run("init", "-q", cwd=d)
    (d / "src" / "pkg").mkdir(parents=True)
    (d / "tests").mkdir()
    (d / "src/pkg/mod.py").write_text("def safe(x):\n    return x\n\n\ndef vulnerable(x):\n    y = x\n    return eval(y)\n")
    (d / "tests/test_mod.py").write_text("def test_a():\n    pass\n")
    (d / "docs.txt").write_text("a\n")
    run("add", ".", cwd=d)
    run("commit", "-qm", "base", cwd=d)
    (d / "src/pkg/mod.py").write_text("def safe(x):\n    return x\n\n\ndef vulnerable(x):\n    y = x\n    return int(y)\n")
    (d / "tests/test_mod.py").write_text("def test_a():\n    assert True\n")
    run("commit", "-qam", "Fix eval in vulnerable (#7)", cwd=d)
    run("config", "uploadpack.allowFilter", "true", cwd=d)                  # lets the treeless history fetch work locally
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    return tmp_path, sha


def fixes_for(tmp_path, **kw):
    return Fixes(tmp_path / "cache", remote=f"file://{tmp_path}/remotes/{{repo}}", **kw)


def test_commit_info_from_a_local_clone_skips_tests_and_gives_hunks(local_repo):
    cache, sha = local_repo
    info = fixes_for(cache)._commit_info("o/r", sha)
    assert info.n_py_files == 2 and [f.path for f in info.files] == ["src/pkg/mod.py"]
    assert info.files[0].hunks == [(7, 1, 7, 1)] and "return eval(y)" in info.files[0].old_source
    res = extract(type("F", (), {"commits": [info]})(), {"pkg.mod": "pkg/mod.py"},
                  lambda rel: "def safe(x):\n    return x\n\n\ndef vulnerable(x):\n    y = x\n    return eval(y)\n")
    assert [(s.module, s.qualname, s.confidence) for s in res.symbols] == [("pkg.mod", "vulnerable", "verified")]


def test_find_caches_result_and_offline_hit_needs_no_network(local_repo):
    cache, sha = local_repo
    g = group([{"type": "FIX", "url": f"https://github.com/o/r/commit/{sha}"}], pkg="pkg")
    fx = fixes_for(cache)
    f1 = fx.find(g)
    assert f1.tier == "T2" and f1.commits[0].sha == sha and f1.unmapped_reason is None
    assert [p.name for p in fx.git_dir.iterdir()] == []                       # the throw-away repository is gone
    f2 = fixes_for(cache, offline=True).find(g)                               # from cache/fixes/<id>.json
    assert f2.commits[0].files[0].path == "src/pkg/mod.py"


def test_unmapped_reasons_without_network(tmp_path):
    fx = Fixes(tmp_path, offline=True)
    assert fx.find(group([], gid="A")).unmapped_reason == "no_ref"
    assert fx.find(group([{"type": "FIX", "url": f"https://gitlab.com/o/r/-/commit/{SHA}"}], gid="B")).unmapped_reason == "non_github"
    assert fx.find(group([{"type": "WEB", "url": f"https://github.com/x/y/commit/{SHA}"}], gid="C")).unmapped_reason == "ambiguous"
    with pytest.raises(OfflineCacheMiss):                                      # a real candidate, empty cache, --offline
        fx.find(group([{"type": "FIX", "url": f"https://github.com/o/r/commit/{SHA}"}], gid="D"))


def test_git_is_called_without_hooks_config_credentials_or_prompts(monkeypatch, tmp_path):
    import reachscan.fixes as F
    seen = {}

    def fake_run(cmd, env, capture_output, timeout):
        seen["cmd"], seen["env"] = cmd, env
        return subprocess.CompletedProcess(cmd, 0, b"ok", b"")
    monkeypatch.setattr(F.subprocess, "run", fake_run)
    F.git(tmp_path, "status")
    cmd = " ".join(seen["cmd"])
    for flag in ("protocol.file.allow=never", "core.hooksPath=/dev/null", "credential.helper="):
        assert flag in cmd
    assert seen["env"]["GIT_CONFIG_GLOBAL"] == "/dev/null" and seen["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_pull_request_number_is_resolved_through_history_search(local_repo):
    cache, sha = local_repo
    fx = fixes_for(cache)
    assert fx._pr_commit("o/r", 7) == sha
    with pytest.raises(Exception, match="pr_not_found"):
        fx._pr_commit("o/r", 8)
    g = group([{"type": "FIX", "url": "https://github.com/o/r/pull/7"}], pkg="pkg")
    f = fx.find(g)
    assert f.tier == "T3" and f.commits[0].sha == sha and [x.path for x in f.commits[0].files] == ["src/pkg/mod.py"]


def test_abbreviated_sha_is_resolved_in_history(local_repo):
    cache, sha = local_repo
    info = fixes_for(cache)._commit_info("o/r", sha[:9])
    assert info.sha == sha and info.files
