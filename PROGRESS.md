# Progress

## Status
- 2026-12-10: **Build step 4 (M5 product, M6 README) done.** SARIF 2.1.0 (validated against the official schema), `reachscan diff` with a Markdown comment, GitHub Action (`action.yml`, `action/entrypoint.py`, example workflow, CI workflow) tested locally against a base/head fixture repository, E8 `results/action_demo.md`, `docs/method.md`, DESIGN.md sections 16 and 17, README written from `results/`. 247 tests pass. The Action has not been run on GitHub. Nothing is running, no container exists.
- 2026-12-10: **Build step 3 (M4 evaluation) done.** Corpus of 30 repositories frozen before any result (`fbfd56c`), baseline and ground truth for all 30, E1 to E7, false-negative review, key plot, `results/summary.json`. Headline: 2,474 osv-scanner alerts, X = 17.3 % pooled (9 % to 61 % depending on the hazard rule), 76 test-executed positives, 76 kept, 71 of them `reachable`, 0 false negatives. Details in the step 3 section. Nothing is running, no container or venv is left. Step 4 (SARIF, diff, Action, README) has not started.
- 2026-12-10: **Build step 2 (M3 reachability) done.** Entry points, call graph, labels, `explain`, JSON report with labels and witness paths, 84-case micro-benchmark (100 %), sample repos, three real-project scans (plus two extra), comparison with JARVIS and PyCG, DESIGN.md sections 7 to 11. Step 3 (evaluation) has not started. Nothing is running; no container was used.
- 2026-12-10: **Build step 1 (M1 and M2) done.** `reachscan inventory` and `reachscan scan --format json|table` work from a lockfile to alerts with vulnerable symbols; every non-malware alert is labelled `unknown`, basis `not-yet-analysed` (no call graph yet). 75 tests pass. Steps 2 to 4 (call graph and labels, evaluation, product and README) have not started.
- Nothing is running: no background job, no container (Docker was not used in this step), `data/timing-cache` removed. `data/` is 879 MB (pkgsrc 522, git history 249, osv 39, osv-scanner binary 56, fixes 15).
- Build steps: 4 (see SPEC.md section 15); all four done.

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

## Build step 3: evaluation (M4)

This step was started by an earlier attempt that was stopped midway: it had frozen the corpus, written the evaluation scripts and run the ground truth and 28 of 30 scans, but had not recorded any of it here. I kept that work (commits `2b7e113` to `cee67fc`), stopped a scan that had been running for 2 h 45 min without output, and finished the rest.

Decisions taken in step 3 (the reasons are in DESIGN.md sections 12 to 15):
28. **Test limits.** 600 s per repository (SPEC: 1,500), 60 s per test, 4 GB (SPEC: 6 GB), so that 30 repositories fit a working day at load 40 to 70. A run that hits the limit is stopped with SIGINT so pytest prints its summary and coverage saves its data.
29. **Heavy wheels** (torch, tensorflow, jax, CUDA and similar pins) reject a repository before install (`rejected_heavy`, 37 of 121 tried): disk budget. The corpus therefore has no GPU-framework projects.
30. **The project is not installed in the container** (its build backend is untrusted code); the host writes a text-only `.dist-info` so tests that read their own version still run.
31. **Coverage core: the default.** `results/coverage_core.csv`: default 1.16x (rich) and 1.33x (poetry) of the plain pytest time, under the 3x limit; `sysmon` changed the test outcome on rich (954 passed, 2 failed, against 956 passed). Load 46 to 53.
32. **Test-runner packages** (pytest and plugins, pluggy, coverage and a few more) are left out of V and Z: every run executes them. Nine alerts, seven of the first 83 positives.
33. **Termination fixes in the call graph** (three failures found on the corpus: a `RecursionError` on gunicorn, a scan that did not finish on mcp-agent tests mode). Cycle guard for self-aliasing class attributes; reuse of cycle-cut inference results after 50,000 computations in one node; the 600 s budget is checked inside type inference; a `RecursionError` in a node becomes an `H2 code` hazard. Four new tests (one fails on the old code; one switches the reuse on for all 84 benchmark cases and checks that no label changes).
34. **No round of call-graph fixes for recall.** The alert-level review has no false negative; the function-level misses fall into six classes without a cheap fix (DESIGN section 14). The numbers are from one round.
35. **The hazard rule stays as specified** (default), although it removes 44 points of X compared with `off`. `--hazards imported-only` is reported as an alternative. Reason: the only evidence for relaxing it is that no test-observed positive needed it, and tests under-approximate.
36. **E5 adapter:** src-layout projects get their `src/` contents at the top of the merged tree (the first run lost flask and click without it). PyCG crashes in its own code on 11 of 12 repositories; reported, not patched.

### Commands (host load average 23 to 79; cores 5-7; every container `--cpuset-cpus 5-7`)
```
PYTHONNOUSERSITE=1 .venv/bin/python -m pytest -q                                   # 223 passed
python eval/select_repos.py ...  ;  python eval/run_corpus.py --target 30          # earlier attempt: logs select_*.log, run_corpus.log
python eval/coverage_core.py results/coverage_core.csv Textualize/rich python-poetry/poetry
taskset -c 5-7 .venv/bin/python eval/scan_corpus.py                                # osv-scanner (median of 3) + reachscan prod/tests + 12 E6 configurations, per repository, data/scan/<id>.json
taskset -c 5-7 .venv/bin/python eval/compare_backends.py results/backends.csv --max 12
taskset -c 5-7 .venv/bin/python eval/time_reach.py results/timing_corpus.csv results/timing_corpus_labels.csv data/corpus/checkout/{pallets__flask,Textualize__rich,huggingface__ml-intern}
taskset -c 5-7 .venv/bin/python eval/evaluate.py --out results
taskset -c 5-7 .venv/bin/python eval/classify_fn.py results/false_negatives.csv ; ... results/function_misses_sample.csv
taskset -c 5-7 .venv/bin/python eval/reachable_unexecuted.py results/reachable_unexecuted.csv
taskset -c 5-7 .venv/bin/python eval/make_plots.py results
```
Ground truth for `Textualize/rich` and `python-poetry/poetry` was run again with `python eval/ground_truth.py OWNER/NAME` because the coverage-core experiment had overwritten their data; both repositories were rescanned afterwards (954 and 3,363 tests passed; corpus file says 956 for rich, a 2-test flake).

### Results (all in `results/`; `summary.json` has the headline numbers)
- **Corpus** (`corpus/repos.json`, `selection_log.csv`): 30 repositories (23 `uv.lock`, 6 `poetry.lock`, 1 `requirements.txt`), 2,474 osv-scanner alert groups, 3,172 pins in total. 121 candidates were tried in the container: 30 accepted, 37 heavy, 45 under 20 passing tests, 9 under 90 % installable. One accepted repository was also on the seed list; the seed list contributed no other accepted repository.
- **E2 parity** (`parity.csv`): vulnerable `(name, version)` pins equal in **30 of 30** lockfiles and all 2,474 alert groups match by alias (M1 asked for 98 %). osv-scanner lists one pin more in most lockfiles: the project itself; unstract: 10 workspace or git packages.
- **E3 alert reduction** (`alerts_by_repo.csv`, prod entries): kept 2,047 of 2,474. **X = 17.3 % pooled**, macro 23.3 % (bootstrap 95 % interval 12.2 to 36.6 %), per repository 0 to 100 %. Removed: 227 package-not-imported (9.2 points), 199 not-installed (8.0), **1 no-path (0.04)**. Labels: 454 reachable, 1,593 unknown, 427 unreachable. Of the unknown: 1,087 hazard (65 % of them with the first hazard in project code), 344 unmapped-imported, 162 weak path.
- **E6 hazard modes** (`ablations.csv`): X = 9.3 % (strict), 17.3 % (default), 32.1 % (direct-only), 32.6 % (imported-only), 61.2 % (off, of which 10 points no-path). Zero false negatives in each. Other switches: weak edges as reachable change 162 alerts from unknown to reachable (X unchanged); `symbols=verified-only` 17.6 %; dropping module-kind symbols or broad fixes changes X by under 0.1 point; `tiers=T1` leaves 2 verifiable alerts (T1 alone is useless), T1+T2 gives the same X and Z as all tiers.
- **E4 soundness** (`soundness.csv`, `confusion.csv`, `false_negatives.csv`): V = 1,492, **Z = 76** positives (55 advisory groups, 15 repositories, all tier T2), **Y = 76 kept** (Wilson 95 % interval 95.2 to 100 %), **Y_strict = 71 reachable** (93.4 %, 85.5 to 97.2 %), **false negatives 0**. The 5 others were `unknown` through weak edges; their root causes: 4 unresolved call site, 1 no static call site. Precision of `reachable` is at least 71 of 527 = 13.5 %; of the 456 reachable alerts with no execution, 300 are in modules the tests loaded and 156 in modules they did not (`reachable_unexecuted.csv`).
- **Function-level soundness** (`function_soundness.csv`, `function_misses_sample.csv`): of 80,195 dependency functions executed by tests (test runner excluded), firm edges reach 63.6 %, firm+weak 85.7 %. Classes of a random 600 misses: module never imported statically 204, unresolved call site 220, no static call site 90, unmodelled dunder 62, property 15, metaclass 9.
- **E1 on the corpus** (`mapping_coverage_corpus.csv`): 1,693 of 2,474 alerts (68 %) have function symbols; `not_in_dist` 247, `no_ref` 207, `only_tests_or_docs` 185, **`symbol_missing` 63 (2.5 %, the open question from step 1)**, `no_py_changes` 39, `no_function` 30, `fetch_failed` 8, `pr_not_found` 2. T3 gave 3 mapped alerts.
- **E5 backends** (`backends.csv`, 12 repositories with at most 80 test files): recall of test-executed project functions, median over repositories: own firm 0.85, own firm+weak 0.98, JARVIS 0.63 (11 of 12 ran; crash on click), PyCG 0.0.8 ran on 1 of 12 (`IndexError` in its own code on the other 11, reproduced without my adapter). Median seconds: own 6.4, JARVIS 4.4, PyCG 1.6.
- **E7 timing** (`timing.csv`, `timing_corpus.csv`): per repository from a warm cache, prod analysis median 17.3 s (0.3 to 145 s), tests analysis 14.9 s; osv-scanner median 2.6 s (0.9 to 6.9). Real CLI, cold / warm median of 3: flask 62 s / 3.3 s, rich 37 s / 10.3 s, ml-intern (177 pins, 237 alerts) 314 s / 54 s (load 49 to 61). ml-intern is at the edge of the budgets (5 min cold including downloads, 60 s warm).
- **Key plot** `results/fig_alert_reduction.png`: one bar per repository, and the cost of the hazard rule.

### Suspicious results examined
- **No-path removes 1 alert.** Not a bug in the label: with the hazard rule off it removes 250. The default marks 1,087 alerts `hazard`; 65 % because of project code (an `importlib.import_module(x)`, `eval` or `getattr` with a computed name), the rest because of dependencies that load their own plugins (PIL, numpy, huggingface_hub, kombu, fsspec). The rule does what SPEC 5.8 says.
- **Recall 76 of 76 looked too good.** Y counts `unknown` as kept, so it is mostly the work of `unknown`. The number that tests the graph is the 71 reachable (93.4 %), and the function-level recall (63.6 % firm, 85.7 % with weak edges) shows the graph is far from complete.
- **Z fell from 83 to 76** when the pytest alerts were removed (they run in every test run). I noticed it from the package list of the positives (pytest 7).
- **Parity 30 of 30** is higher than the 6 of 9 on fixtures: the fixtures were built to contain unpinned lines and constraints, the corpus lockfiles are machine-written. Not a reason to distrust it: pins, versions and alias groups are compared one by one.
- **A scan that ran for 2 h 45 min** was `mcp-agent` in tests mode: exponential type inference in scipy and mpmath code, plus a budget that was only checked between nodes. Fixed (decision 33).
- **PyCG on 1 of 12.** I reproduced the crash on flask's files outside my adapter before reporting it as the tool's.

### Problems and open items after step 3
- **X is small and almost entirely not from the call graph.** The README must say so: 17.3 % pooled (9 to 61 % by hazard mode), of which 8.0 points are markers and 9.2 points are packages no reached module imports. The bullet must not claim a call-graph reduction beyond that. `[X]` stays unfilled in the README until step 4 words it from `summary.json`.
- Z = 76 is small and concentrated (pypdf 13, soupsieve 10); no T1 or T3 positive exists.
- 2 of 30 repositories (fastapi_mcp, click) have no recognised entry point and ran in `library` mode (every public function is an entry): the most generous setting.
- 63 alerts (2.5 %) lose their symbols to `symbol_missing`; T3 is nearly useless (3 mapped, 21 `symbol_missing`).
- Cold scan of a 177-pin project takes 314 s on the loaded host.
- Not built: offline matcher, `Pipfile.lock`, `pdm.lock`, `pylock.toml`.
- Files on disk: `data/` is 4.7 GB (uv wheel cache and stale scans removed), `.venv-jarvis` and `.venv-pycg` kept. No container, no venv under `data/venvs`, nothing running.

## Build step 4: product and README (M5 and M6)

Decisions taken in step 4 (reasons in DESIGN.md section 16):
37. **Alert identity in `diff` is (advisory group id, package).** An alert is new if the head has it with a counted label (`reachable`; also `unknown` with `--include-unknown`) and the base does not have it with a counted label. So `unknown` in the base and `reachable` in the head is new; the same advisory in another package is new; a version bump of the same package is not.
38. **`--fail-on` defaults to `reachable` in `diff` and in the Action** (SPEC 5.10 left it open). Failing on `unknown` by default would fail every dependency bump of a project with one dynamic import. `--fail-on unknown|any` lists unknown alerts too.
39. **The base is scanned in a temporary `git worktree`, not stored.** A base without any lockfile is an empty report. A base commit missing from the clone is exit code 2 with the hint `fetch-depth: 0`. Outside a pull request there is no base: every counted alert of the head is listed and nothing is posted.
40. **SARIF.** Only alerts that are not `unreachable` become results (no suppressed results). `security-severity` is mapped from the OSV severity word (9.5 / 8.0 / 5.5 / 3.0) instead of a CVSS base score computed from the vector (SPEC 10.2 said "CVSS base score when known"; computing v4 scores is a second piece of code to get right). The JSON report got an additive field `witness_locations` (file, line, package per witness frame) for the code flow; dependency frames carry the path inside the unpacked wheel.
41. **Recorded cache `fixtures/cache`** (960 KB: OSV answers, the five fix commits as hunks and old-side sources, unpacked jinja2 3.1.2 and markupsafe 2.1.3) is committed so that the Action tests and `tests/test_sample_repo.py` run offline on a fresh clone. Before, `test_sample_repo.py` was skipped without a filled `data/`.
42. **`fixtures/pr-demo` + `fixtures/make_fixture.sh`** build the pull-request repository (branches `main`, `feature`, `pin-only`) instead of committing a nested git repository.
43. **No `eval/run_all.sh`.** The steps ran at different times and take hours; a wrapper that nobody ran end to end would be untested. The README lists the commands in order. Instead I added `eval/fetch_corpus.py`, because `eval/select_repos.py probe` resolves the current HEAD of each candidate, so re-running the selection builds a different corpus than the frozen one; `fetch_corpus.py` checks out the commits of `corpus/repos.json`. And `eval/fetch_osv_scanner.sh` (download of the baseline binary with its checksum), which step 1 had done by hand.
44. **The Action is not published and was not run on GitHub.** Tested: the entrypoint (in-process, fake event, fake `gh`, socket guard). Not tested: the YAML as executed by GitHub, `actions/setup-python`, `actions/cache`, a real `gh pr comment`. `action.yml` and the workflows are only checked for YAML syntax.
45. **README per-repository table** is generated (`eval/readme_tables.py` -> `results/per_repo_table.md`) so that the numbers are copied by a script, not by me.
46. **CV bullet.** See the end of this section.

### Commands and results (host load average 43 to 59)
```
PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python -m pytest -q                              # 247 passed
PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/action_demo.py results/action_demo.md  # E8
python eval/readme_tables.py results/alerts_by_repo.csv results/per_repo_table.md
sh eval/fetch_osv_scanner.sh <dir>        # checked: downloads v2.7.1, SHA-256 equals the pinned value
python eval/fetch_corpus.py --dest <dir> tarpas/pytest-testmon     # checked: HEAD equals the commit in corpus/repos.json
```
- **M5 checks.** SARIF validates against the official 2.1.0 schema (`tests/test_sarif.py`; the schema is `tests/data/sarif-schema-2.1.0.json`, fetched from the OASIS repository, SHA-256 in `tests/data/README.md`); a test shows the validator rejects a document with a bad `level` and one without `version`. `tests/test_action.py` (10 tests) runs `action/entrypoint.py` against `fixtures/make_fixture.sh`'s repository: the comment mentions `GHSA-cpwx-vrp4-4pq7` and a witness path (`demo_app.cli:<module>` to `jinja2.filters:do_attr`), exit code 1, dry run never calls the fake `gh`, a real run calls `gh pr comment 7 --body-file <file>`, `comment: false` and `fail-on: none` behave, pin-only branch exits 0 with no comment, base without lockfile, missing base commit (exit 2 with hint), push event, lockfile input relative to the repository in both checkouts. A socket guard makes any network use a failure. `.github/workflows/ci.yml` runs the unit tests (Python 3.11 and 3.13).
- **E8** (`results/action_demo.md`): `feature` (pins `jinja2==3.1.2` and renders with `attr`): head has 3 reachable, 2 unknown, 0 unreachable; 3 new reachable alerts listed, 5 SARIF results, exit 1, 0.4 s. `pin-only` (same pin, never imported): 0 / 0 / 5, no new alerts, 0 SARIF results, exit 0, 0.2 s (both offline from `fixtures/cache`, load 55.7).
- **Mutation spot check** (7 deliberate breakages of the new code, tests run): all 7 caught; the first round left one alive (lockfile input resolved against the working directory instead of the repository), which led to `test_lockfile_input_is_relative_to_the_repository_in_both_checkouts`. Other mutants: new-alert test removed, dry-run guard removed, exit code ignoring `fail-on`, SARIF level, witness line, comment frame limit.
- **Suspicious results examined.** (1) The `feature` comment lists 3 alerts, two of them for `do_xmlattr`, which the fixture never uses: Jinja registers all filters at import (DESIGN section 9). It is the registry over-approximation, not a bug; DESIGN section 16 and the README say so. (2) `test_cli.py::test_exit_codes` expected `--format sarif` to exit 2 (the placeholder from step 1); it now expects 0. (3) The first `test_push_event...` failed because the push event still carried a pull-request number from the helper: the entrypoint now posts only for `pull_request*` events.
- **Fresh clone check** (`git clone` of the committed repository into a scratch directory, then the README's commands): `uv venv`, `uv pip install -e '.[dev,eval]'`, `pytest -q` green (247 tests), `reachscan scan fixtures/sample-repo --cache-dir fixtures/cache --offline --format sarif` gives valid SARIF (5 results, checked against the schema). The same scan with an empty cache and network (`--cache-dir <empty dir>`) gave the same five labels in 5.2 s (load 38 to 54), so the recorded cache matches live OSV and GitHub data of 2026-12-10.
- **Cleanup.** No container, image, volume, background job or git worktree exists (`docker ps -a --filter name=reachability-scanner` empty). Deleted the gitignored leftovers `.venv-jarvis`, `.venv-pycg` (rebuild: `sh eval/build_backend_venvs.sh`), `data/scan-repos` (rebuild: `sh eval/fetch_scan_repos.sh`), `data/demo-cache`, `data/scan-out`, `data/scan_old`. `data/venvs` is empty. `data/` is 4.5 GB, under the 10 GB budget (cache 2.6 GB, corpus checkouts 0.8 GB, pkgsrc 0.7 GB, git 0.3 GB); `.venv` (the product's own environment) is kept. `git status` is clean and no tracked file is larger than 400 KB.

### CV bullet wording (filled only from `results/summary.json`)
> Built a reachability-aware dependency scanner for Python projects (OSV advisories, fix-commit function mapping, call-graph analysis). On 30 open-source repos it removed 17 % of osv-scanner's alerts (production entry points; 9 points from packages never imported, 8 points from environment markers, 0.04 points from call-graph paths, and 78 % of the kept alerts stay `unknown`) and kept 76 of 76 alerts whose vulnerable function the repos' own test suites executed (71 labelled `reachable` rather than `unknown`), verified automatically under coverage in an offline container; shipped as a CLI (JSON, SARIF) and a GitHub Action that comments on PRs adding a reachable vulnerability.

[N] = `n_repos` 30, [X] = `X_pooled` 0.1726, [Z] = 76, [Y] = 76 and `Y_strict` = 71. "Hand-verified" is reworded as the template in SPEC 6.5 says. The shorter form "cut alerts by 17 %" without the split would overstate what the call graph did; the split is in the bullet on purpose. Not claimed: any rate for vulnerabilities in code that tests do not run.

### Problems and open items after step 4
- The Action has not run on GitHub (decision 44).
- The label `reachable` flags registry-style functions (`do_xmlattr` in the fixture) and class-hierarchy overrides; the PR comment shows the witness so that a reader can see why.
- `unknown` is 78 % of the kept alerts (64 % of all osv-scanner alerts); it is never hidden and `--fail-on unknown` is opt-in.
- Not built: offline matcher, `Pipfile.lock`, `pdm.lock`, `pylock.toml`. `--entries tests` and `library` modes are not offered by the Action beyond the `entries` input.
- Re-running the whole evaluation takes hours and gives slightly different numbers (OSV, PyPI, host load).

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
