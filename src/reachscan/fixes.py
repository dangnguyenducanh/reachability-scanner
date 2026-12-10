"""Find the upstream fix commit of an advisory and the hunks it changed (SPEC 5.3).

Plain git only (no GitHub API, no tokens): `git fetch --depth 2 origin <sha>` into a
per-repository directory under data/git/.  Nothing from a fetched repository is ever
executed: hooks are disabled, global config and credential helpers are ignored.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .inventory import norm
from .osv import AlertGroup, OfflineCacheMiss, _safe

REASONS = ("no_ref", "non_github", "fetch_failed", "pr_not_found", "pr_ambiguous",
           "ambiguous", "no_py_changes", "only_tests_or_docs")
# when several tiers fail, report the most informative reason first
_REASON_ORDER = ("only_tests_or_docs", "no_py_changes", "pr_ambiguous", "pr_not_found",
                 "fetch_failed", "ambiguous", "non_github", "no_ref")

_SKIP_PATH = re.compile(r"(^|/)(tests?|testing|docs?|examples?|benchmarks?)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$|(^|/)setup\.py$")
_GH_REPO = re.compile(r"github\.com[/:]([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$", re.I)
_COMMIT = re.compile(r"^https?://github\.com/([^/]+)/([^/#?]+)/(?:pull/\d+/commits|commit)/([0-9a-fA-F]{7,40})(?:[/?#.].*)?$")
_PR = re.compile(r"^https?://github\.com/([^/]+)/([^/#?]+)/pull/(\d+)(?:/files)?/?(?:[?#].*)?$")
_OTHER_COMMIT = re.compile(r"^https?://(?!github\.com)[^/]+/.+/(?:-/)?commits?/[0-9a-fA-F]{7,40}")
_FULL = re.compile(r"^[0-9a-f]{40}$")


def skip_path(path: str) -> bool:
    """Tests, docs, examples, benchmarks and setup.py never hold a vulnerable function."""
    return bool(_SKIP_PATH.search(path))


@dataclass
class FileChange:
    path: str
    hunks: list[tuple[int, int, int, int]]  # (old_start, old_count, new_start, new_count)
    old_source: str | None                  # None when the file is new in the commit
    added: list[list[str]] = field(default_factory=list)  # added lines per hunk (needed to tell code from comments)


@dataclass
class CommitInfo:
    repo: str                               # "owner/repo"
    sha: str                                # full 40-hex sha
    files: list[FileChange] = field(default_factory=list)  # non-skipped .py files only
    n_py_files: int = 0                     # .py files in the diff before skipping


@dataclass
class FixInfo:
    group: str
    tier: str | None                        # "T1" | "T2" | "T3" | None
    commits: list[CommitInfo]
    unmapped_reason: str | None

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, text: str) -> "FixInfo":
        d = json.loads(text)
        return cls(d["group"], d["tier"],
                   [CommitInfo(c["repo"], c["sha"], [FileChange(f["path"], [tuple(h) for h in f["hunks"]], f["old_source"], f["added"])
                                                     for f in c["files"]], c["n_py_files"]) for c in d["commits"]],
                   d["unmapped_reason"])


# ------------------------------------------------------------------ candidate extraction

def github_repo(url: str) -> str | None:
    m = _GH_REPO.search(url)
    return f"{m.group(1)}/{m.group(2)}" if m else None


@dataclass
class Candidates:
    t1: list[tuple[str, str]] = field(default_factory=list)   # (repo, sha)
    t2: list[tuple[str, str]] = field(default_factory=list)   # (repo, sha-or-abbrev)
    t3: list[tuple[str, int]] = field(default_factory=list)   # (repo, pr number)
    rejected_web: int = 0                                      # WEB commit URLs from unrelated repos
    non_github: bool = False


def candidates(group: AlertGroup) -> Candidates:
    c = Candidates()
    name = norm(group.package)
    own_repos: set[str] = set()  # repos the record itself names as the project's home
    for rec in group.records:
        for a in rec.get("affected", []):
            for rng in a.get("ranges", []):
                if rng.get("type") == "GIT":
                    repo = github_repo(rng.get("repo", ""))
                    if repo is None:
                        c.non_github = True
                        continue
                    own_repos.add(repo.lower())
                    for e in rng.get("events", []):
                        if _FULL.match(e.get("fixed", "")):
                            c.t1.append((repo, e["fixed"]))
        for ref in rec.get("references", []):
            if ref.get("type") in ("PACKAGE", "GIT") and (r := github_repo(ref["url"])):
                own_repos.add(r.lower())
    seen: set = set()
    # FIX refs first, then WEB (SPEC 5.3 T2); WEB refs must come from a repo that looks like the package
    for want in ("FIX", "WEB"):
        for rec in group.records:
            for ref in rec.get("references", []):
                rtype = ref.get("type")
                if (rtype != "FIX") if want == "FIX" else (rtype in ("FIX", "PACKAGE", "GIT")):
                    continue
                url = ref["url"]
                if m := _COMMIT.match(url):
                    repo = f"{m.group(1)}/{m.group(2)}"
                    ok = want == "FIX" or norm(m.group(2)) == name or repo.lower() in own_repos
                    if not ok:
                        c.rejected_web += 1
                    elif (repo, m.group(3).lower()) not in seen:
                        seen.add((repo, m.group(3).lower()))
                        c.t2.append((repo, m.group(3).lower()))
                elif m := _PR.match(url):
                    repo = f"{m.group(1)}/{m.group(2)}"
                    ok = want == "FIX" or norm(m.group(2)) == name or repo.lower() in own_repos
                    if ok and (repo, int(m.group(3))) not in c.t3:
                        c.t3.append((repo, int(m.group(3))))
                elif _OTHER_COMMIT.match(url):
                    c.non_github = True
    return c


# ------------------------------------------------------------------ git access

class GitError(Exception):
    pass


_TRANSIENT = re.compile(r"RPC failed|timed out|Could not resolve|early EOF|returned error: 5\d\d|Connection (reset|refused)|unexpected disconnect", re.I)


def git(repo_dir: Path, *args: str, timeout: int = 60, retries: int = 3, check: bool = True, allow_file: bool = False) -> str:
    """Run git without hooks, config, credentials or prompts; retry transient network errors.
    `allow_file` is only for tests that fetch from a local directory; real fetches never allow the file protocol."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(repo_dir.parent),
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C", "GIT_ASKPASS": "true"}
    cmd = ["git", "-c", "protocol.file.allow=" + ("always" if allow_file else "never"), "-c", "protocol.ext.allow=never", "-c", "credential.helper=",
           "-c", "core.hooksPath=/dev/null", "-c", "core.quotepath=off", "-C", str(repo_dir), *args]
    err = ""
    for attempt in range(retries + 1):
        try:
            p = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            err = "timeout"
            break  # a slow fetch is not retried: 60 s x retries would stall a whole scan
        else:
            if p.returncode == 0:
                return p.stdout.decode("utf-8", "replace")
            err = p.stderr.decode("utf-8", "replace")
            if not _TRANSIENT.search(err):
                break
        time.sleep(2 ** attempt)
    if check:
        raise GitError(err.strip()[:300])
    return ""


def parse_diff(text: str) -> dict[str, tuple[list[tuple[int, int, int, int]], list[list[str]]]]:
    """`git diff -U0` output -> {old-side path: (hunks, added lines per hunk)}.
    Pure additions of whole files have no old side and are dropped."""
    out: dict[str, tuple[list, list]] = {}
    cur: str | None = None
    in_hunk = False  # "--- x" is a header only before the first @@ of a file, else it is a removed line
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur, in_hunk = None, False
        elif line.startswith("@@") and cur is not None:
            m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if m:
                a, b, c, d = m.groups()
                out[cur][0].append((int(a), 1 if b is None else int(b), int(c), 1 if d is None else int(d)))
                out[cur][1].append([])
                in_hunk = True
        elif in_hunk:
            if line.startswith("+"):
                out[cur][1][-1].append(line[1:])
        elif line.startswith("--- "):
            cur = None if line == "--- /dev/null" else line[6:] if line.startswith("--- a/") else line[4:]
            if cur is not None:
                out.setdefault(cur, ([], []))
    return out


class Fixes:
    def __init__(self, cache_dir: Path, offline: bool = False, refresh: bool = False, budget_mb: int = 3000,
                 remote: str = "https://github.com/{repo}.git"):
        self.budget_bytes = budget_mb << 20
        self.cache = Path(cache_dir)
        self.fix_dir = self.cache / "fixes"
        self.git_dir = self.cache / "git"
        self.remote, self.offline, self.refresh = remote, offline, refresh
        self._file_remote = remote.startswith("file://")  # tests only
        self.fix_dir.mkdir(parents=True, exist_ok=True)
        self.git_dir.mkdir(parents=True, exist_ok=True)
        self.fetches = 0
        self._history: set[str] = set()
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _git(self, d: Path, *args: str, **kw) -> str:
        return git(d, *args, allow_file=self._file_remote, **kw)

    def _lock(self, repo: str) -> threading.Lock:
        """One history fetch/search at a time per repository (scans run groups in threads)."""
        with self._guard:
            return self._locks.setdefault(repo, threading.Lock())

    def _init(self, d: Path, repo: str) -> Path:
        d.mkdir(parents=True, exist_ok=True)
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", self.remote.format(repo=repo))
        return d

    def _net(self, what: str) -> None:
        if self.offline:
            raise OfflineCacheMiss(what)
        self.fetches += 1
        # disk guard: the host disk is nearly full, so a runaway fetch must stop instead of filling it
        used = int(subprocess.run(["du", "-sb", str(self.git_dir)], capture_output=True, text=True).stdout.split()[0])
        if used > self.budget_bytes:
            raise GitError(f"git cache over budget ({used >> 20} MB)")

    def _ensure_history(self, repo: str) -> Path:
        """data/git/<owner>__<repo>__hist: commits of the default branch, no trees and no blobs (13 MB for mlflow
        against 590 MB with blob:none; 2 s to fetch). Used for pull-request search and abbreviated SHAs."""
        d = self.git_dir / (repo.replace("/", "__") + "__hist")
        if not (d / ".git").exists():
            self._init(d, repo)
        if repo not in self._history:
            self._net(f"history {repo}")
            self._git(d, "fetch", "-q", "--filter=tree:0", "--no-tags", "origin", "+HEAD:refs/reachscan/head", timeout=300)
            self._history.add(repo)
        return d

    def _commit_info(self, repo: str, sha: str) -> CommitInfo:
        """Fetch `sha` and its parent into a throw-away repository, read the diff and the old-side files, delete it.
        Only the result is cached (data/fixes), so the disk cost of a big project (tensorflow: 1 GB when kept) is zero."""
        if not _FULL.match(sha):  # abbreviated: resolve in the default-branch history
            with self._lock(repo):
                h = self._ensure_history(repo)
                full = self._git(h, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}", check=False).strip()
            if not full:
                raise GitError("abbreviated sha not found in default branch history")
            sha = full
        self._net(f"fetch {repo} {sha}")
        tmp = Path(tempfile.mkdtemp(prefix="fix-", dir=self.git_dir))
        try:
            d = self._init(tmp, repo)
            self._git(d, "fetch", "-q", "--depth", "2", "--no-tags", "origin", sha)
            changes = parse_diff(self._git(d, "diff", "-U0", "--no-renames", f"{sha}^1", sha, "--", "*.py"))
            info = CommitInfo(repo, sha, n_py_files=len(changes))
            for path, (hunks, added) in changes.items():
                if skip_path(path):
                    continue
                info.files.append(FileChange(path, hunks, self._git(d, "show", f"{sha}^1:{path}", check=False), added))
            return info
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _pr_commit(self, repo: str, number: int) -> str:
        with self._lock(repo):
            return self._pr_commit_locked(repo, number)

    def _pr_commit_locked(self, repo: str, number: int) -> str:
        d = self._ensure_history(repo)
        shas: set[str] = set()
        for pat in (f"(#{number})", f"Merge pull request #{number} "):
            out = self._git(d, "log", "--format=%H", "--fixed-strings", f"--grep={pat}", "refs/reachscan/head", timeout=120)
            shas.update(out.split())
        if not shas:
            raise GitError("pr_not_found")
        if len(shas) > 1:
            raise GitError("pr_ambiguous")
        return shas.pop()

    # ---- main entry ----
    def find(self, group: AlertGroup) -> FixInfo:
        path = self.fix_dir / f"{_safe(group.id)}.json"
        if path.is_file() and not self.refresh:
            return FixInfo.from_json(path.read_text())
        info = self._find(group)
        path.write_text(info.to_json())
        return info

    def _find(self, group: AlertGroup) -> FixInfo:
        c = candidates(group)
        if not (c.t1 or c.t2 or c.t3):
            reason = "ambiguous" if c.rejected_web else "non_github" if c.non_github else "no_ref"
            return FixInfo(group.id, None, [], reason)
        failures: list[str] = []
        for tier, items in (("T1", c.t1), ("T2", c.t2), ("T3", c.t3)):
            commits: list[CommitInfo] = []
            for repo, ref in items:
                try:
                    sha = self._pr_commit(repo, ref) if tier == "T3" else ref
                    commits.append(self._commit_info(repo, sha))
                except OfflineCacheMiss:
                    raise
                except GitError as e:
                    msg = str(e)
                    failures.append(msg if msg in ("pr_not_found", "pr_ambiguous") else "fetch_failed")
            if any(ci.files for ci in commits):
                return FixInfo(group.id, tier, commits, None)
            if commits:
                failures.append("only_tests_or_docs" if any(ci.n_py_files for ci in commits) else "no_py_changes")
        if c.rejected_web and not failures:
            failures.append("ambiguous")
        reason = next(r for r in _REASON_ORDER if r in failures)
        return FixInfo(group.id, None, [], reason)
