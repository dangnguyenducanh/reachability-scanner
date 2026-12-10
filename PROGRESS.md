# Progress

## Status
- 2026-12-10: **Build step 2 (M3 reachability) done.** Entry points, call graph, labels, `explain`, JSON report with labels and witness paths, 84-case micro-benchmark (100 %), sample repos, three real-project scans (plus two extra), comparison with JARVIS and PyCG, DESIGN.md sections 7 to 11. Step 3 (evaluation) has not started. Nothing is running; no container was used.
- 2026-12-10: **Build step 1 (M1 and M2) done.** `reachscan inventory` and `reachscan scan --format json|table` work from a lockfile to alerts with vulnerable symbols; every non-malware alert is labelled `unknown`, basis `not-yet-analysed` (no call graph yet). 75 tests pass. Steps 2 to 4 (call graph and labels, evaluation, product and README) have not started.
- Nothing is running: no background job, no container (Docker was not used in this step), `data/timing-cache` removed. `data/` is 879 MB (pkgsrc 522, git history 249, osv 39, osv-scanner binary 56, fixes 15).
- Build steps: 4 (see SPEC.md section 15); step 2 done.

## Decisions
Spec-time decisions 1 to 10 are in SPEC.md section 2 (product is stdlib plus `packaging`; own AST call graph with JARVIS/PyCG only as comparison; OSV HTTP API; fix commits via plain git; labels and edge strengths; test-suite ground truth in `python:3.12-slim --network none`; pre-registered corpus rule; osv-scanner v2.7.1 baseline; "hand-verified" reworded; cores 5-7). Decisions taken during step 1, with reasons (DESIGN.md has the long form):
11. **Constraints.** `-c file` pins a package only if some requirement asks for it (pip semantics); a constraint-only pin is not installed and becomes a note. SPEC 5.1 said "follow -c": following it literally would invent pins nobody installs.
12. **Unpinned requirements** (`>=`, no specifier) are skipped and printed. osv-scanner turns them into a lower-bound pin. Differences are listed in `results/parity_fixtures.csv`.
13. **uv forks.** A package locked in several versions keeps its `resolution-markers` as the pin's markers.
14. **No offline matcher** (SPEC 4.1 fallback on the PyPI dump). A first run without network exits 3; the cache covers later runs. It would be a second copy of the server's PEP 440 matching.
15. **Fix commits are not kept.** Each is fetched with `--depth 2` into a throw-away repository and only the result (hunks, old-side sources) is cached in `data/fixes/`. Reason: kept blobless history was 2.6 GB for tensorflow, kept depth-2 commits 1 GB. History for pull-request search and abbreviated SHAs is commits-only (`--filter=tree:0`, 13 MB for mlflow). A `budget_mb` guard (3000) stops fetching when `data/git` grows past it.
16. **Symbol rules added after reading real diffs** (each has a unit test): an insertion belongs to a function only inside it or when indented deeper than its `def` (also after trailing blank lines); docstring-only hunks and insertions into docstrings are dropped; `__version__ = ...` lines count as trivial; class-body and module-level lines give the `<module>` symbol with confidence `module-only`.
17. **sdist roots** also try `lib/` next to `src/` (found through markdown2).
18. **Gold set** = 28 advisories (SPEC asked for 20); bundles are recorded in `tests/data/gold/` so the test needs no network.
19. **Parity** was run on all 9 fixture lockfiles instead of the 5 the step asked for.
20. `.gitignore` anchors `data/` to the repository root (`/data/`) so that `tests/data/` is tracked.
21. Exit codes: unreadable or unsupported lockfile and unsupported `--format` give 2 (via `ValueError`), offline cache miss gives 3.
22. HTTP: OSV record downloads run 8 in parallel (64 sequential GETs took 42 s cold); transient 5xx and 429 are retried with backoff.

## Commands and measured results (host load average 25 to 47 throughout; every timing says which)

### Environment
```
uv venv --python 3.13 .venv && uv pip install --python .venv/bin/python -e '.[dev,eval]'
PYTHONNOUSERSITE=1 .venv/bin/python -m pytest -q          # 75 passed
```

### osv-scanner baseline (D11)
`data/bin/osv-scanner` v2.7.1 (osv-scalibr 0.5.3), downloaded from the release; SHA-256 `fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8` equals the line in `osv-scanner_SHA256SUMS`.
Confirmed with `--help` and real runs (the spec had marked these as unverified):
- `osv-scanner scan source --no-resolve --format json --all-packages --lockfile <path>` is valid. JSON on stdout, progress on stderr, exit code 1 when vulnerabilities exist (not a failure), 0 when none.
- JSON shape: `results[].packages[].{package{name,version,ecosystem,purl}, groups[{ids, aliases, max_severity}], vulnerabilities[]}`. `groups` exists, so no alias closure of my own is needed on that side. `--all-packages` also lists packages without vulnerabilities.
- It follows `-r` includes in requirements.txt, ignores `-c`, lists unpinned lines as pins (`urllib3>=1.26` becomes `1.26`, `numpy` becomes version `""`), and lists git and workspace packages of uv.lock as pins.
- Call analysis exists only for Go and Rust (`--call-analysis`), so for Python it is a version matcher.
Run through `eval/run_osv_scanner.py`.

### M1 inventory and parity (E2, fixtures only)
```
PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/parity.py tests/data/lockfiles results/parity_fixtures.csv
```
9 lockfiles (3 requirements.txt, 3 poetry.lock generated with Poetry 2.5.3, 3 uv.lock generated with uv 0.12.23; file hashes trimmed, one git-source package added by hand to uv_sources). Same day as the OSV queries (2026-12-10).
- 6 of 9: identical pins, identical vulnerable (name, version) sets, identical alert-group counts (poetry_basic 15 groups, poetry_groups 18, poetry_markers 64, req_hashes 18, uv_basic 14, uv_markers 64).
- 3 of 9 differ, all explained in the `cause` column: req_basic (osv-scanner counts `urllib3>=1.26` and an empty-version `numpy` as pins: 26 groups against my 14), req_includes (constraint file: `requests` 2.31.0 against osv-scanner's lower bound 2.0), uv_sources (osv-scanner lists git and local packages as pins). Wherever the pins agree, the groups agree.
- Not met literally: M1 asks for 98 % of lockfiles with equal vulnerable sets; on these fixtures it is 6 of 9 (67 %). The other 3 differ by design (decisions 11 and 12), not by an error I could not explain. The corpus-wide parity belongs to step 3.

### M2 advisories, fixes, symbols
- OSV: a second identical run makes 0 HTTP requests (test `test_second_identical_run_makes_zero_http_requests`; the CLI also runs fully with `--offline` from the cache). Alias grouping test: the 10 raw ids of `jinja2==3.1.2` fall into exactly 5 groups, each id in one group.
- Zip-slip: `../x.py`, `/abs.py`, `pkg/../../up.py` and symlink members are rejected for zip and tar (tests); size limits tested.
- **Gold set** (`tests/test_gold.py`; expectations in `tests/data/gold_symbols.json` were written from the diffs before the extractor ran on them): **28 of 28 advisories reproduce their symbol set exactly**, 28 distinct advisories in 21 packages. This number needs context: the first run gave 25 of 28 (89.3 %, below the 90 % bar). The three mismatches: (a) an insertion after the blank line that trails `UploadFile.__init__` was lost: extractor bug, fixed; (b) markdown2's module was named `lib.markdown2` because the sdist layout guess ignored `lib/`: extractor bug, fixed; (c) setuptools GHSA-5rjg-fvgr-3xxf: I had written the old-side function as expected, but 78.1.0 does not contain it (the code is inline in `_download_url`), so the right result under rule 5.4.7 is `symbol_missing` and no symbol: my expectation was wrong, corrected after grepping the installed file, and the case now tests the `symbol_missing` reason. The set was written by the same person who wrote the extractor and has 28 entries: it is a regression test, not an accuracy estimate.
- **E1 mapping coverage** (`PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/mapping_coverage.py --sample 300`, `results/mapping_coverage.csv`; about 17 min cold at load about 35, 15 s warm):
  - Whole OSV PyPI dump of 2026-12-10: 27,243 records, 8,455 non-malware non-withdrawn alias groups (per package). A candidate fix reference exists for 18.1 % through T1, 64.8 % through T1+T2, **69.1 % through T1+T2+T3**. No candidate: 29.6 % `no_ref`, 0.9 % `ambiguous`, 0.4 % `non_github`.
  - Seeded random sample of 300 groups through the real pipeline (git fetch, newest affected version's wheel or sdist): **127 (42.3 %) reach function symbols**, 4 module-only, 3 `no_function`, 12 `not_in_dist`, 2 `source_unavailable`, 1 `no_version_listed`; stopped before symbols: 87 `no_ref`, 43 `no_py_changes`, 13 `only_tests_or_docs`, 4 `ambiguous`, 3 `non_github`, 1 `pr_not_found`. No `fetch_failed`, no crash.
  - The tensorflow family (tensorflow, tensorflow-cpu, tensorflow-gpu: 1,292 groups, 15 % of the dump) has C++ fixes: it gives 37 of the 56 `no_py_changes` / `only_tests_or_docs` in the sample. Without it (n = 261) **126 (48.3 %) reach function symbols**. Both views are in the CSV (`*_excl_tensorflow` scopes).
  - Among groups whose fix was found, the share reaching function symbols: T1 15 of 19, T2 109 of 125, T3 3 of 5 (T3 numbers are tiny).
  - The 41 % without a commit reference in SPEC 4.2 was counted per OSV record; per alias group it is 31 % without any candidate.
- **E7 cost** (`PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/time_scan.py results/timing_step1.csv tests/data/lockfiles/req_hashes tests/data/lockfiles/poetry_markers`; `results/timing_step1.csv`; jobs 4; load average 37 to 47):

| project | alerts (with symbols) | cold, seconds | warm median (min to max of 5), seconds |
|---|---|---|---|
| req_hashes (4 pins) | 18 (15) | 14.0 | 0.29 (0.25 to 0.37) |
| poetry_markers (4 pins, pillow 9.0.0 and urllib3 1.26.5) | 64 (45) | 105.2 | 1.87 (1.16 to 2.15) |

  Cold time is network (OSV, git fetches, PyPI downloads). Before the OSV record downloads were parallelised the same cold runs took 22.2 s and 154.9 s.
- **Suspicious results examined.** The first scan of req_hashes showed `certifi:<module>`, `idna.package_data:<module>`, `urllib3._version:<module>`: those fixes bump `__version__`; version lines are now trivial (test added) and the alerts report `no_function`. The gold result of 100 % looked too good: see the gold paragraph. The sample's 14 % `no_py_changes` looked high: it is the tensorflow family.
- Mutation spot checks (8 deliberate breakages of the code, tests run): 4 caught at once; 4 survived. Three led to added tests (direct URL requirements, longest module suffix, git hardening flags); the fourth (removing the `..` check in the zip guard) is an equivalent mutant because a second check on the resolved path rejects the same member.

## Build step 2: reachability (M3)

Decisions taken in step 2 (reasons in DESIGN.md sections 7 to 11):
23. **Two search passes, two strengths.** `reachable` needs a firm path; a weak-only path is `unknown` with the weak path as witness; hazards turn `unreachable` into `unknown`. Class-hierarchy overrides are firm (SPEC 5.6); this makes `WindowsFileLock._acquire` reachable from a Linux program (poetry). Left as is until the ground truth can say whether it is a false positive.
24. **Protocol methods and `getattr(obj, "prefix" + x)` on a known class give weak edges** instead of nothing or a hazard (two cases found while writing the benchmark: a visitor class and an `__iter__` implemented in a dependency).
25. **The hazard rule of SPEC 5.8 is implemented as written and not tuned** on the three real projects (reason: no ground truth yet). Its cost is the main open question (below).
26. **Comparison venvs.** `.venv-jarvis` (Python 3.13) and `.venv-pycg` (Python 3.10 from `/usr/bin/python3.10`; PyCG 0.0.8 needs `setuptools<81` for `pkg_resources`, added to `eval/requirements-pycg.txt`). Both tools analyse one source tree, so the adapter copies project and dependency sources into one tree. Built by `eval/build_backend_venvs.sh`.
27. **Real projects for the timing runs** are plain shallow clones at pinned commits (`eval/fetch_scan_repos.sh`): healthchecks, poetry, beets (required three) and searxng, textual (extra, because the first three have few alerts).

### Commands and results (host load average 33 to 50 throughout; cores 5-7)
```
PYTHONNOUSERSITE=1 .venv/bin/python -m pytest -q                       # 194 passed (callgraph cases: 84)
taskset -c 5-7 sh eval/build_backend_venvs.sh                          # .venv-jarvis, .venv-pycg
taskset -c 5-7 .venv/bin/python eval/backends_micro.py results/backends_micro.csv      # also writes *_summary.csv
taskset -c 5-7 .venv/bin/python eval/time_reach.py results/timing_step2.csv results/scan_labels_step2.csv data/scan-repos/{healthchecks,poetry,beets}
taskset -c 5-7 .venv/bin/python eval/time_reach.py results/timing_step2_more.csv results/scan_labels_step2_more.csv data/scan-repos/{searxng,textual}
taskset -c 5-7 .venv/bin/python eval/ablate_real.py results/ablation_step2.csv data/scan-repos/{beets,poetry,textual}
```
- **Micro-benchmark** (`tests/callgraph_cases/`, 84 cases: 42 expect `reachable`, 29 `unreachable` twins, 13 `unknown`): own analysis 84 of 84 (a benchmark I wrote together with the analysis: a regression test, not an accuracy estimate; it grew while I read real code, e.g. cases 15d to 15f, 16d, 16e, 41b, 41c, 49, 49b, 51, 51b, 52, 52b). Each case runs in under 5 ms.
- **Mutation spot check**: 6 deliberate breakages (weak edges counted as firm, `TYPE_CHECKING` bodies analysed, `__main__` block merged into the module node, pure lookups counted as hazards for unimported packages, marker evaluation off, CHA off) were all caught by the existing tests.
- **JARVIS and PyCG on the same cases** (`results/backends_micro_summary.csv`): of the 42 reachable cases JARVIS finds 24 and PyCG 21; each reports 1 of the 29 twins as reachable (`21b`: they run the `__main__` block on import); on the 13 dynamic cases both say "unreachable" (they have no `unknown`). No tool failed to run after the adapter fix (the first run had 1 adapter error each, an entry file inside a package). Many misses are by definition (my benchmark counts a function passed as an argument as called). Total 5.9 s (JARVIS) and 12.5 s (PyCG) for 84 cases at load 50. DESIGN.md section 10 has the caveats. The comparison on real repositories is E5, step 3.
- **Sample repos** (`fixtures/sample-repo`, `fixtures/sample-repo-unused`, both pinned to `jinja2==3.1.2`): `do_attr` advisory GHSA-cpwx-vrp4-4pq7 is `reachable` (`symbol-path`) in the first; all 5 advisories of the second are `unreachable` (`package-not-imported`). Not what I expected: `do_xmlattr` is also `reachable` in the first, because Jinja registers all filters in a dict at import (address taken); documented in DESIGN.md section 9.
- **Real projects** (`results/timing_step2.csv`, `results/scan_labels_step2.csv`; cold = empty cache, warm = `--offline`, median of 3):

| project | pins | alerts | reachable / unknown / unreachable | cold | warm median (min to max) |
|---|---|---|---|---|---|
| healthchecks | 15 | 0 | 0 / 0 / 0 | 5.8 s | 2.2 s (2.05 to 2.30) |
| poetry | 77 | 30 (filelock) | 15 / 15 / 0 | 28.4 s | 5.1 s (4.98 to 5.34) |
| beets | 187 | 30 (filelock) | 0 / 30 / 0 | 91.2 s | 15.8 s (14.39 to 15.84) |
| searxng (extra) | 17 | 0 | 0 / 0 / 0 | 8.8 s | 2.0 s (1.86 to 2.05) |
| textual (extra) | 111 | 162 | 31 / 131 / 0 | 123.0 s | 7.8 s (6.79 to 7.92) |

  All inside the budgets (60 s warm, 5 min cold). They are not a stress test: healthchecks and searxng pin current releases (0 alerts, so no fix or symbol work), and the alerts of poetry and beets are all filelock.
- **Suspicious results examined.** (1) beets: 30 of 30 `unknown`. Cause: one `compile`/`eval` in the project's template engine (H2). With `--hazards off` all 30 become `unreachable`. (2) textual: 0 of 162 `unreachable`. Cause: `App.get_driver_class` imports a module named by an environment variable (H1, unknown argument), which applies to every package. With hazards off, 113 of 162 are `unreachable`. (3) poetry: 15 `reachable` all through overrides of `BaseFileLock._acquire`, one of them the Windows class. The rule is doing what SPEC 5.8 says; the result is that on these three projects it leaves 0 of 222 alerts `unreachable` (156 of 222 with the rule off, `results/ablation_step2.csv`). No decision yet: step 3 must show whether the ground truth ever contradicts an `unreachable` that the rule withheld.
- Weak edges matter little here: `--weak reachable` changes 1 alert (poetry) and 10 (textual) from `unknown` to `reachable`; `--weak dropped` changes nothing.

### Problems and open items after step 2
- **Hazard rule too coarse for real projects** (above): the answer to "alerts cut by X %" depends on it. First thing to look at after the ground truth exists (E6).
- **Registries and CHA make `reachable` generous** (jinja filters, Windows lock class): precision of `reachable` is a lower bound anyway (SPEC 5.9) and the ground-truth positives are what I can check.
- **The call-graph benchmark passes 100 % by construction.** The real test is the false-negative review in step 3.
- The micro-benchmark counts `unknown` as "kept" for my tool; JARVIS and PyCG cannot say `unknown`.
- Exit-code and `explain` behaviour are tested only on cached recordings and the two sample repos.
- Files left on disk: `data/scan-repos` (165 MB), `data/demo-cache`, `.venv-jarvis`, `.venv-pycg`; step 3 needs the venvs, so I kept them. `data/` is 1.3 GB.

## Homework facts used by the spec (measured 2026-12-10)
- OSV PyPI dump: 27,243 records, 12,169 `MAL-`; of 14,453 non-malware non-withdrawn advisories 8,527 (59.0 %) have a GitHub commit URL or GIT range.
- `git fetch --depth 2 origin <sha>` works against github.com (1.2 s, 424 KB).
- Container probe: `python:3.12-slim` with the host `uv` mounted installs wheels into a bind-mounted venv, and the venv runs with `--network none`.
- Lockfiles exist at the root of: fastapi/full-stack-fastapi-template, paperless-ngx, mealie, sentry, poetry, textual, beets, zulip, saleor, airflow, pydantic-ai, browser-use, open-webui (uv.lock or poetry.lock); healthchecks, searxng, netbox, home-assistant (requirements.txt).
- The osv-scanner binary could not be downloaded during spec writing; step 1 downloaded and verified it (section above).

## Problems and open items
- Corpus-wide parity with osv-scanner (98 % target) and the measurement of `COVERAGE_CORE` (ctrace vs sysmon, SPEC 5.9) are step 3 work.
- `Pipfile.lock`, `pdm.lock`, `pylock.toml` are not supported (osv-scanner supports them); documented in SPEC 5.1.
- `requirements.txt` files with another name are parsed by extension (`.txt`, `.in`); osv-scanner's treatment of such names was not tested.
- sdist-only dependencies use a layout guess (`src/`, `lib/`, top directory); an unusual `package_dir` still defeats it. Wheels are exact.
- A symbol whose function was renamed between the installed version and the fix commit is dropped (`symbol_missing`) and the advisory becomes unmapped; one gold case shows it. How often this happens is measured in step 3.
- The `verified` / `name-only` split has not been looked at on a corpus; how the evaluation uses it is decided in step 3.
- `tests/record_gold.py` and `eval/mapping_coverage.py` need network and the dump; the test suite itself does not.
