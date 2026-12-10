"""The Action's entrypoint against a fixture repository with a base and a head commit (fixtures/make_fixture.sh).

`fixtures/cache` answers every OSV, git and PyPI request, and a socket guard makes any network use a failure, so
these tests also show that dry-run mode makes no call to GitHub.  `gh` is replaced by a script that records its
arguments."""
import importlib.util
import json
import socket
import stat
import subprocess
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("entrypoint", ROOT / "action" / "entrypoint.py")
entrypoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entrypoint)

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "repo"
    subprocess.run(["sh", str(ROOT / "fixtures" / "make_fixture.sh"), str(d)], check=True, capture_output=True)
    return d


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    """A `gh` that writes its arguments to a file; returns that file's path (absent = never called)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "gh.log"
    gh = bin_ / "gh"
    gh.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_}:{__import__('os').environ['PATH']}")
    return log


def env_for(repo, tmp_path, branch, **extra):
    git(repo, "checkout", "-q", branch)
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"number": 7, "pull_request": {"number": 7, "base": {"sha": git(repo, "rev-parse", "main")}}}))
    env = {"GITHUB_WORKSPACE": str(repo), "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event),
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), "GITHUB_OUTPUT": str(tmp_path / "output.txt"),
           "REACHSCAN_CACHE": str(ROOT / "fixtures" / "cache"), "INPUT_OFFLINE": "true",
           "REACHSCAN_COMMENT_FILE": str(tmp_path / "comment.md"), "INPUT_SARIF_PATH": str(tmp_path / "out.sarif")}
    env.update(extra)
    return env


def test_pull_request_adding_a_reachable_vulnerability_fails_with_a_comment(repo, tmp_path, fake_gh):
    code = entrypoint.run(env_for(repo, tmp_path, "feature", REACHSCAN_DRY_RUN="1"))
    assert code == 1
    comment = (tmp_path / "comment.md").read_text()
    assert "GHSA-cpwx-vrp4-4pq7" in comment and "jinja2==3.1.2" in comment and "3.1.6" in comment
    # the witness path starts at the project's console script module and ends in the vulnerable function
    assert "demo_app.cli:<module>" in comment and "jinja2.filters:do_attr" in comment
    assert (tmp_path / "summary.md").read_text() == comment
    assert not fake_gh.exists(), "dry run must not call gh"
    assert "new-alerts=3" in (tmp_path / "output.txt").read_text()
    jsonschema.Draft4Validator(SCHEMA).validate(json.loads((tmp_path / "out.sarif").read_text()))


def test_without_dry_run_the_comment_is_posted_with_gh(repo, tmp_path, fake_gh):
    assert entrypoint.run(env_for(repo, tmp_path, "feature")) == 1
    args = fake_gh.read_text().split()
    assert args[:3] == ["pr", "comment", "7"] and args[3] == "--body-file" and args[4] == str(tmp_path / "comment.md")


def test_comment_false_posts_nothing(repo, tmp_path, fake_gh):
    assert entrypoint.run(env_for(repo, tmp_path, "feature", INPUT_COMMENT="false")) == 1
    assert not fake_gh.exists()


def test_fail_on_none_reports_but_exits_0(repo, tmp_path, fake_gh):
    assert entrypoint.run(env_for(repo, tmp_path, "feature", **{"INPUT_FAIL_ON": "none", "REACHSCAN_DRY_RUN": "1"})) == 0
    assert "GHSA-cpwx-vrp4-4pq7" in (tmp_path / "comment.md").read_text()


def test_pinning_a_vulnerable_package_without_using_it_is_quiet(repo, tmp_path, fake_gh):
    """osv-scanner would flag all five advisories of this pull request; reachscan finds them unreachable."""
    assert entrypoint.run(env_for(repo, tmp_path, "pin-only")) == 0
    assert "adds no reachable" in (tmp_path / "comment.md").read_text()
    assert not fake_gh.exists()
    assert json.loads((tmp_path / "out.sarif").read_text())["runs"][0]["results"] == []


def test_alert_that_exists_in_the_base_is_not_new(repo, tmp_path, fake_gh):
    """Compare the head with itself (base = the feature commit): nothing is new."""
    env = env_for(repo, tmp_path, "feature", REACHSCAN_DRY_RUN="1")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
    event["pull_request"]["base"]["sha"] = git(repo, "rev-parse", "feature")
    Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps(event))
    assert entrypoint.run(env) == 0


def test_base_without_a_lockfile_makes_every_alert_new(repo, tmp_path, fake_gh):
    git(repo, "checkout", "-q", "main")
    git(repo, "rm", "-q", "requirements.txt")
    git(repo, "commit", "-q", "-m", "drop the lockfile")
    git(repo, "checkout", "-q", "feature")
    event = tmp_path / "event.json"
    env = env_for(repo, tmp_path, "feature", REACHSCAN_DRY_RUN="1")
    event.write_text(json.dumps({"pull_request": {"number": 7, "base": {"sha": git(repo, "rev-parse", "main")}}}))
    assert entrypoint.run(env) == 1


def test_missing_base_commit_is_exit_2_with_a_hint(repo, tmp_path, fake_gh, capsys):
    env = env_for(repo, tmp_path, "feature", REACHSCAN_DRY_RUN="1")
    Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps({"pull_request": {"number": 7, "base": {"sha": "0" * 40}}}))
    assert entrypoint.run(env) == 2
    assert "fetch-depth: 0" in capsys.readouterr().err


def test_push_event_has_no_base_and_never_comments(repo, tmp_path, fake_gh):
    env = env_for(repo, tmp_path, "feature")
    env["GITHUB_EVENT_NAME"] = "push"
    Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps({"ref": "refs/heads/feature"}))
    assert entrypoint.run(env) == 1                       # all reachable alerts of the head count
    assert not fake_gh.exists()


def test_base_worktree_is_removed(repo, tmp_path, fake_gh):
    entrypoint.run(env_for(repo, tmp_path, "feature", REACHSCAN_DRY_RUN="1"))
    assert len(git(repo, "worktree", "list").splitlines()) == 1


def test_lockfile_input_is_relative_to_the_repository_in_both_checkouts(repo, tmp_path, fake_gh):
    assert entrypoint.run(env_for(repo, tmp_path, "feature", INPUT_LOCKFILE="requirements.txt", REACHSCAN_DRY_RUN="1")) == 1
    assert "GHSA-cpwx-vrp4-4pq7" in (tmp_path / "comment.md").read_text()
