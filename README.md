# reachscan

A reachability-aware dependency vulnerability scanner for Python projects: a CLI (table, JSON, SARIF) and a GitHub Action.

## 1. Project Introduction

reachscan is a dependency vulnerability scanner for Python projects that checks whether the vulnerable code is reachable. It reads exact versions from `requirements.txt`, `poetry.lock` or `uv.lock`, asks OSV which advisories apply, finds the commit that fixed each advisory and takes the functions that commit changed as the vulnerable functions, then builds a call graph from the project's entry points into the installed dependencies and labels every advisory `reachable`, `unreachable` or `unknown`. `unknown` is never hidden. It is a CLI (table, JSON, SARIF) and a GitHub Action that comments on pull requests that add a reachable vulnerability.

I built it because a scanner like osv-scanner reports every advisory whose version range matches, most of which concern functions the project never runs, and developers learn to ignore the list. I wanted to find out how much of that list a call graph can honestly remove. The answer on 30 repositories is: less than I hoped, and almost none of it from the call graph itself. The table in section 2 says exactly how much.

## 2. Project Overview, Features and Results

### Features

- Reads exact pins from `requirements.txt`, `poetry.lock` or `uv.lock`; anything it cannot pin (`>=`, VCS, local path) is listed as skipped, not dropped.
- Maps each OSV advisory to the functions its fix commit changed, then labels it `reachable` (with a witness path), `unreachable` or `unknown`.
- Output as a table, JSON (witness path with file and line) or SARIF 2.1.0; `explain` prints the fix commit, the vulnerable function and the path from an entry point; `diff` compares a base and a head scan.
- A GitHub Action that comments on pull requests that add a reachable vulnerability.

```
reachscan scan fixtures/sample-repo --cache-dir fixtures/cache --offline
```

```
ID                       PACKAGE                LABEL          BASIS              SYMBOLS
GHSA-cpwx-vrp4-4pq7      jinja2==3.1.2          reachable      symbol-path        jinja2.filters:do_attr
GHSA-gmj6-6f8f-6699      jinja2==3.1.2          unknown        symbol-weak-path   jinja2.compiler:CodeGenerator.visit_FromImport
GHSA-h5c8-rqwp-cp95      jinja2==3.1.2          reachable      symbol-path        jinja2.filters:do_xmlattr
GHSA-h75v-3vvj-5mfj      jinja2==3.1.2          reachable      symbol-path        jinja2.filters:<module>, jinja2.filters:do_xmlattr
GHSA-q2x7-8rv6-6q7h      jinja2==3.1.2          unknown        hazard:H2          jinja2.sandbox:SandboxedEnvironment.call, ...
```

`fixtures/cache` is a recorded cache of that project's OSV answers, fix commits and Jinja sources, so the command needs no network; without `--cache-dir` and `--offline` the tool asks osv.dev, fetches the fix commits from GitHub and the wheels from PyPI, and caches them under `~/.cache/reachscan`. `reachscan explain GHSA-cpwx-vrp4-4pq7 fixtures/sample-repo ...` prints the fix commit, the vulnerable function and the path from an entry point (`sample_app.cli:<module> -> sample_app.render:<module> -> jinja2:<module> -> ... -> jinja2.filters:do_attr`).

Two things in that output are worth reading carefully. `do_attr` is the one the sample really calls. `do_xmlattr` is also `reachable` although the sample never uses that filter: Jinja puts every filter in a table when it is imported, so a call graph cannot tell which filter a template will call. I report it as reachable (the safe side) and the path shows why.

Command line:

```
reachscan scan [PATH] [--lockfile FILE]... [--entries prod|tests|library] [--entry module:func]...
               [--format table|json|sarif] [--output FILE] [--fail-on reachable|unknown|any|none]
               [--cache-dir DIR] [--offline] [--refresh] [--show-all] [--jobs N]
reachscan inventory [PATH] [--json]
reachscan explain ALERT_ID [PATH]
reachscan diff --base REF_OR_SCAN_JSON --head PATH_OR_SCAN_JSON [--include-unknown] [--format markdown|json]
```

Exit codes: 0 nothing at or above `--fail-on`, 1 alerts at or above it, 2 usage or parse error, 3 `--offline` and the cache has no answer. Entry points: `prod` (console scripts, `__main__`, Django and web handlers; default), `tests`, `library` (every public function; also the fallback when none is found, and the report says so).

#### GitHub Action

`action.yml` is a composite action; `examples/reachscan-pr.yml` is a workflow to copy. On a pull request it scans the base commit in a temporary git worktree and the head, lists the alerts that the head adds and that are `reachable` (with `fail-on: unknown`, also `unknown`), posts them as a comment with `gh pr comment`, writes the job summary, writes the head's SARIF for `github/codeql-action/upload-sarif`, and fails the job according to `fail-on`. The checkout needs `fetch-depth: 0` so that the base commit exists.

What is tested: `tests/test_action.py` runs `action/entrypoint.py` against a git repository built by `fixtures/make_fixture.sh` (a base commit and two pull-request branches) with a faked event, offline and with a socket guard, and a fake `gh`: the comment names the advisory and shows the witness path, the exit code is 1, dry run (`REACHSCAN_DRY_RUN=1`) never calls `gh`, a base without a lockfile and a missing base commit are handled. What is not tested: the YAML run by GitHub itself, `actions/setup-python`, `actions/cache` and a real `gh` on a real pull request. I did not publish the Action.

### Architecture

```mermaid
flowchart LR
  L["lockfile<br/>requirements.txt / poetry.lock / uv.lock"] --> INV["inventory.py<br/>exact pins, markers"]
  INV --> OSVC["osv.py<br/>OSV querybatch, alias groups, cache"]
  OSVC --> FIX["fixes.py<br/>fix commit by plain git<br/>tiers T1 / T2 / T3"]
  FIX --> SYM["symbols.py<br/>diff hunks to functions"]
  INV --> SRC["sources.py<br/>unpack wheels / sdists, never import"]
  SRC --> CG["callgraph.py<br/>firm and weak edges, hazards"]
  PRJ["project source<br/>entrypoints.py"] --> CG
  SYM --> LAB["label.py<br/>reachable / unknown / unreachable + witness path"]
  CG --> LAB
  LAB --> REP["report.py<br/>table, JSON, SARIF"]
  LAB --> DIF["diffmode.py<br/>base vs head"]
  DIF --> ACT["action/entrypoint.py<br/>PR comment, exit code"]
  subgraph eval["evaluation (eval/), containers with no network"]
    SEL["select_repos.py<br/>run_corpus.py"] --> GT["ground_truth.py<br/>tests under coverage"]
    BASE["run_osv_scanner.py<br/>baseline"] --> EV["evaluate.py"]
    GT --> EV
  end
  LAB --> EV
```

### Method

1. **Inventory.** Exact pins only; anything I cannot pin (`>=`, VCS, local path) is listed as skipped, not dropped.
2. **Advisories.** OSV's batch API, cached on disk; the server matches version ranges, as osv-scanner does. Advisories are grouped by alias, so a GHSA, a PYSEC and a CVE for the same bug count once.
3. **Fix commit to vulnerable functions.** Three tiers: a git range in the record (T1), a commit URL in its references (T2), a pull-request URL resolved by searching the default branch (T3). Plain `git fetch` of that one commit, no API, no token. The functions of the pre-fix file that contain a changed line are the vulnerable symbols; they are looked up in the installed version (`verified`, `name-only`, or dropped as `symbol_missing`). If no commit or no Python function is found, the alert says why.
4. **Call graph.** Built from the entry points over the project and the unpacked sources of every pin (nothing is installed or imported). Firm edges come from names and types I resolved; weak edges are guesses by method name. `reachable` needs a firm path; a weak-only path is `unknown`.
5. **Labels.** `unreachable` is only said when no path exists and no hazard could bridge the gap: code chosen by a string at run time (dynamic import, `eval`, plugin lookup) turns `unreachable` into `unknown`. The first matching rule decides: marker false for CPython 3.12 on Linux, source unavailable or budget exceeded, no mapped function, firm path, weak path, hazard, no path.
6. **Product.** Table, JSON (witness path with file and line), SARIF 2.1.0 (validated against the official schema in the tests), `explain`, `diff` and the Action.

`docs/method.md` is the long form. `DESIGN.md` has the trade-offs and the known weak spots: the edge table, the list of constructs the graph does not model, why the hazard rule exists and what it costs.

#### How I measured

- **Corpus** (`corpus/repos.json`, frozen and committed before the first result, see `git log`). GitHub search (stars, activity, size) plus a seed list, then mechanical filters: a supported lockfile, at least 80 % of requirement lines pinned for `requirements.txt`, Python 3.12 compatible, at least 2 alert groups, at least 20 test functions, at least 90 % of the pins installable as wheels, at least 20 tests passing offline. 121 candidates were tried in containers; 30 were accepted, 37 were rejected as too heavy (torch, tensorflow, CUDA wheels: disk budget), 45 had fewer than 20 passing tests and 9 installed under 90 % (`corpus/selection_log.csv`). The corpus therefore has no GPU-framework projects.
- **Baseline.** osv-scanner v2.7.1 on the same lockfile, release binary with the SHA-256 checked, `scan source --no-resolve`.
- **Ground truth.** For each repository, the locked wheels are installed into a venv in a container; the repository's tests run in a second container (`--network none`, no capabilities, non-root, memory and pid limits) under `coverage`. A vulnerable function with an executed line is a positive. The test-runner packages (pytest, pluggy, coverage and a few more) are left out because every run executes them. A positive called `unreachable` is a certain error of the tool; a negative proves nothing, so precision can only be a lower bound.
- **Metrics.** X = 1 − kept/osv-scanner alerts. V = alerts with a function symbol in repositories whose tests ran (1,492). Z = positives in V (76). Y = positives that `--entries tests` keeps; Y_strict = those labelled `reachable`. False negatives = positives labelled `unreachable`.

### Repository layout

```
src/reachscan/    inventory, osv, fixes, symbols, sources, entrypoints, callgraph, label, report, diffmode, cli
action.yml, action/entrypoint.py, examples/reachscan-pr.yml, .github/workflows/ci.yml
fixtures/         sample projects, make_fixture.sh (base and pull-request branches), cache/ (recorded OSV, git and PyPI answers)
tests/            unit tests, an 84-case call-graph micro-benchmark, a 28-advisory gold set, SARIF schema, Action
eval/ corpus/ results/    evaluation scripts, the frozen corpus, every result file
SPEC.md DESIGN.md PROGRESS.md docs/method.md
```

MIT licence. `fixtures/cache` contains unpacked sources of jinja2 3.1.2 (BSD-3-Clause) and markupsafe 2.1.3 (BSD-3-Clause) and `tests/data/sarif-schema-2.1.0.json` is the OASIS SARIF schema; both are test data.

### Results

30 open-source Python repositories, chosen by a rule I wrote down before running anything (`corpus/`), compared with osv-scanner v2.7.1 on the same lockfiles. Ground truth is automatic: each repository's own test suite runs under `coverage` in an offline container, and "a test executed the vulnerable function" is a positive. Nothing was labelled by hand. Every row names the file it comes from; the commands are under [Getting Started](#4-getting-started-setup-and-running-instructions).

| | Result | File |
|---|---|---|
| Repositories | 30 (23 `uv.lock`, 6 `poetry.lock`, 1 `requirements.txt`), 3,172 pins | `results/summary.json` |
| Agreement with osv-scanner | the same vulnerable pins in 30 of 30 lockfiles; all 2,474 alert groups match by alias | `results/parity.csv` |
| **Alerts removed (X)**, production entry points | **17.3 %** pooled (427 of 2,474 alerts); macro average over repositories 23.3 % (bootstrap 95 % interval 12.2 to 36.6 %); per repository from 0 % to 100 % | `results/alerts_by_repo.csv` |
| ... where the reduction comes from | 9.2 points packages that no reached module imports, 8.0 points environment markers that are false on Linux with Python 3.12, **0.04 points (1 alert) from the call graph** | `results/summary.json` |
| What is kept | 2,047 of 2,474: 454 `reachable` (18.4 % of all alerts), 1,593 `unknown` (64.4 % of all alerts, 78 % of the kept ones) | `results/alerts_by_repo.csv` |
| Why `unknown` is large | 1,087 of the 1,593 stay unknown because of a hazard (a dynamic import, `eval`, a plugin lookup) somewhere the analysis cannot see through. Hazard rule off: X = 61.2 %; imported-only 32.6 %; direct-only 32.1 %; as shipped 17.3 %; strict 9.3 % | `results/ablations.csv` |
| Soundness against the tests | 76 alerts (Z) had a vulnerable function that a test executed. `--entries tests` keeps all 76 (95 % interval 95.2 to 100 %), labels 71 `reachable` (93.4 %, interval 85.5 to 97.2 %), **0 false negatives**. The 71 is the number that tests the graph; the 5 others were rescued by weak edges and are `unknown` | `results/soundness.csv`, `results/confusion.csv` |
| Precision of `reachable` | at least 13.5 % (71 of 527 `reachable` alerts were executed by a test). A lower bound: tests do not run everything | `results/confusion.csv` |
| Call graph against executed code | of 80,195 dependency functions that tests executed, firm edges reach 63.6 % and firm plus weak edges 85.7 % | `results/function_soundness.csv` |
| Mapping advisory to function | 68 % of the corpus alerts (1,693 of 2,474) have function symbols. In the whole OSV PyPI dump, 69.1 % of 8,455 advisory groups have a candidate fix commit at all, and 42.3 % of a random 300 reach function symbols | `results/mapping_coverage_corpus.csv`, `results/mapping_coverage.csv` |
| Other call-graph tools (12 repositories) | recall of test-executed project functions, median: mine 0.85 (0.98 with weak edges), JARVIS 0.63 (ran on 11 of 12), PyCG 0.0.8 ran on 1 of 12 | `results/backends.csv` |
| Cost | a scan from a warm cache takes a median of 32.3 s per repository (1.5 to 289 s, host load 23 to 76); osv-scanner takes a median of 2.6 s. Cold scan of a 177-pin project (237 alerts): 314 s | `results/alerts_by_repo.csv`, `results/timing.csv`, `results/timing_corpus.csv` |
| Pull-request Action on its fixture | a branch that pins `jinja2==3.1.2` and calls its `attr` filter: 3 new reachable alerts listed, exit code 1. A branch that pins the same version and never imports it: 5 alerts, all `unreachable`, nothing posted, exit code 0 | `results/action_demo.md` |

How to read this. On this corpus the tool removes about a sixth of osv-scanner's alerts, nearly all by checking markers and imports, which a lockfile reader could do without a call graph. The call graph's contribution is on the other side: it labels 454 alerts `reachable` with a witness path, and in the 76 cases where a test executed the vulnerable function it never said `unreachable`. How much is removed depends mostly on the hazard rule (9 % to 61 %), and I kept the cautious default. The "kept 76 of 76" figure is mostly the work of `unknown`: the call graph alone found 71.

![For each repository: what reachscan does with each osv-scanner alert, and what the hazard rule costs](results/fig_alert_reduction.png)

Left: one bar per repository, sorted by osv-scanner alert count (number at the right). Blue shades are suppressed alerts, orange `unknown`, red `reachable`, hatched where a test executed the vulnerable function. Right: alerts removed under each hazard mode, with the false negatives against the test ground truth. Made by `eval/make_plots.py`.

<details>
<summary>Per-repository table (30 rows and the pooled row, from <code>results/alerts_by_repo.csv</code> via <code>eval/readme_tables.py</code>)</summary>

"With symbols" = alerts mapped to at least one vulnerable function. "Verifiable" = alerts with a function symbol in repositories whose tests ran. "Test-executed" = verifiable alerts whose vulnerable function a test executed; "of those kept" = how many of them `--entries tests` keeps. Scan seconds are a warm-cache production scan; load is the host load average at the time (median in the pooled row).

| repository | lockfile | pins | direct | osv-scanner alerts | with symbols | reachable | unknown | unreachable (not installed / not imported / no path) | kept % | X % | verifiable | test-executed | of those kept | scan s (warm) | load |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| NVIDIA/SkillSpector | uv.lock | 167 | 37 | 46 | 29 | 2 | 44 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 24 | 0 | 0 | 39.7 | 40.9 |
| EverMind-AI/EverOS | uv.lock | 149 | 48 | 129 | 86 | 24 | 105 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 78 | 5 | 5 | 31.9 | 32.3 |
| x-hw/amazing-qr | uv.lock | 20 | 8 | 116 | 77 | 15 | 45 | 56 (56 / 0 / 0) | 51.7 | 48.3 | 39 | 5 | 5 | 3.1 | 29.6 |
| yihong0618/bilingual_book_maker | requirements.txt | 46 | 0 | 22 | 15 | 7 | 15 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 13 | 3 | 3 | 12.7 | 31.1 |
| GreyDGL/PentestGPT | uv.lock | 83 | 19 | 39 | 36 | 8 | 31 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 36 | 2 | 2 | 19.6 | 32.0 |
| wilsonfreitas/awesome-quant | uv.lock | 21 | 3 | 30 | 15 | 7 | 23 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 15 | 0 | 0 | 6.2 | 43.3 |
| tarpas/pytest-testmon | uv.lock | 30 | 11 | 30 | 29 | 0 | 0 | 30 (0 / 30 / 0) | 0.0 | 100.0 | 29 | 0 | 0 | 1.5 | 51.7 |
| duckdb/dbt-duckdb | uv.lock | 148 | 30 | 63 | 59 | 0 | 63 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 58 | 0 | 0 | 34.4 | 52.6 |
| Graphify-Labs/graphify | uv.lock | 203 | 80 | 30 | 29 | 0 | 30 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 29 | 0 | 0 | 146.7 | 63.0 |
| pallets/flask | uv.lock | 78 | 25 | 66 | 52 | 1 | 65 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 49 | 1 | 1 | 28.8 | 69.6 |
| tadata-org/fastapi_mcp | uv.lock | 65 | 20 | 118 | 62 | 16 | 53 | 49 (0 / 48 / 1) | 58.5 | 41.5 | 57 | 4 | 4 | 44.4 | 76.2 |
| abi/screenshot-to-code | poetry.lock | 90 | 21 | 204 | 141 | 59 | 145 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 135 | 11 | 11 | 105.7 | 75.9 |
| mingrammer/diagrams | poetry.lock | 41 | 2 | 89 | 35 | 1 | 57 | 31 (31 / 0 / 0) | 65.2 | 34.8 | 22 | 0 | 0 | 15.1 | 60.7 |
| virattt/ai-hedge-fund | poetry.lock | 130 | 22 | 79 | 56 | 30 | 49 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 55 | 0 | 0 | 125.8 | 59.4 |
| python-poetry/poetry | poetry.lock | 77 | 33 | 30 | 29 | 15 | 15 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 29 | 2 | 2 | 13.3 | 73.1 |
| jdepoix/youtube-transcript-api | poetry.lock | 17 | 6 | 13 | 9 | 4 | 8 | 1 (0 / 1 / 0) | 92.3 | 7.7 | 8 | 4 | 4 | 7.2 | 55.1 |
| soxoj/maigret | poetry.lock | 99 | 39 | 46 | 30 | 13 | 30 | 3 (3 / 0 / 0) | 93.5 | 6.5 | 27 | 0 | 0 | 35.8 | 56.4 |
| RDFLib/rdflib | uv.lock | 76 | 24 | 7 | 5 | 0 | 7 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 5 | 1 | 1 | 16.5 | 61.4 |
| MemoriLabs/Memori | uv.lock | 192 | 41 | 194 | 114 | 13 | 175 | 6 (6 / 0 / 0) | 96.9 | 3.1 | 105 | 9 | 9 | 147.2 | 57.8 |
| streamlink/streamlink | uv.lock | 91 | 37 | 3 | 3 | 0 | 0 | 3 (3 / 0 / 0) | 0.0 | 100.0 | 0 | 0 | 0 | 9.7 | 46.5 |
| vitalik/django-ninja | uv.lock | 93 | 21 | 116 | 78 | 0 | 63 | 53 (53 / 0 / 0) | 54.3 | 45.7 | 48 | 0 | 0 | 73.4 | 45.6 |
| Textualize/rich | uv.lock | 57 | 11 | 74 | 71 | 0 | 30 | 44 (44 / 0 / 0) | 40.5 | 59.5 | 29 | 0 | 0 | 17.9 | 71.2 |
| Zipstack/unstract | uv.lock | 270 | 23 | 141 | 106 | 5 | 62 | 74 (0 / 74 / 0) | 47.5 | 52.5 | 100 | 0 | 0 | 108.1 | 49.5 |
| pallets/click | uv.lock | 73 | 18 | 74 | 41 | 0 | 0 | 74 (0 / 74 / 0) | 0.0 | 100.0 | 34 | 0 | 0 | 32.7 | 44.7 |
| specular-org/Specular | uv.lock | 48 | 6 | 25 | 23 | 4 | 21 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 23 | 3 | 3 | 8.2 | 39.6 |
| Genshin-bots/gsuid_core | uv.lock | 197 | 57 | 3 | 3 | 0 | 0 | 3 (3 / 0 / 0) | 0.0 | 100.0 | 0 | 0 | 0 | 101.7 | 43.0 |
| benoitc/gunicorn | uv.lock | 37 | 13 | 8 | 7 | 0 | 8 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 7 | 0 | 0 | 2.6 | 64.0 |
| huggingface/ml-intern | uv.lock | 177 | 26 | 237 | 152 | 79 | 158 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 145 | 5 | 5 | 289.2 | 23.3 |
| ApodexAI/FrontierAgent | uv.lock | 163 | 35 | 152 | 127 | 81 | 71 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 124 | 15 | 15 | 128.2 | 40.1 |
| lastmile-ai/mcp-agent | uv.lock | 234 | 42 | 290 | 174 | 70 | 220 | 0 (0 / 0 / 0) | 100.0 | 0.0 | 169 | 6 | 6 | 109.5 | 56.6 |
| **pooled** |  | 3172 | 758 | 2474 | 1693 | 454 | 1593 | 427 (199 / 227 / 1) | 82.7 | 17.3 | 1492 | 76 | 76 | 32.3 (median) | 52.2 (median) |

</details>

### Benchmarks and measurements

Timings are in the "Cost" row of the results table (`results/alerts_by_repo.csv`, `results/timing.csv`, `results/timing_corpus.csv`). The ground-truth containers ran under `--network none` with memory and pid limits (see "How I measured"); the coverage tracer overhead is in `results/coverage_core.csv` (1.16x and 1.33x of plain pytest). The host was a shared machine: heavy work was pinned to cores 5 to 7 with `taskset -c 5-7`, and the load average was 23 to 76 during the per-repository scans (load per repository is in the per-repository table). Ratios are more reliable than seconds. A cold scan of the largest corpus project took 314 s, close to the 5 minutes I had set as a budget.

### What didn't work

- **The call graph removes almost nothing by itself.** 1 alert of 2,474 (0.04 points). I expected tens of percent. Of the reduction, 8.0 points are markers and 9.2 points are packages nobody imports. `results/summary.json`.
- **The hazard rule hides most of the possible reduction.** One `eval` or one `importlib.import_module(name_from_env)` in a project makes every dependency that nothing imports `unknown`: 1,087 of 1,593 unknown alerts. With the rule off X is 61.2 % and 801 alerts with a function symbol are called `unreachable` that no test executed. I kept the cautious default because tests under-approximate what a plugin or an environment variable does in production; the corpus has no positive that needed the rule, but 76 positives are a small sample. `results/ablations.csv`.
- **"Kept 76 of 76" flatters the call graph.** It counts `unknown` as kept. The graph alone found 71 of 76 (93.4 %), and at function level firm edges reach 63.6 % of the 80,195 functions that tests executed. A random 600 of the misses: module never imported statically 204, unresolved call site (receiver type unknown) 220, no static call site 90, unmodelled dunder 62, property 15, metaclass 9. None of these has a cheap fix, and I did not fit the graph to the corpus after seeing them. `results/function_misses_sample_classes.csv`, `results/false_negatives_classes.csv`.
- **`reachable` is generous.** 13.5 % of `reachable` alerts were executed by a test (a lower bound). Two causes I can name: class-hierarchy overrides are firm edges, so a Windows-only `WindowsFileLock._acquire` is reachable from a Linux program; and registries (Jinja's filter table) make every registered function reachable. `results/reachable_unexecuted.csv`.
- **About a third of advisories cannot be mapped to a function.** In the OSV PyPI dump, 30.9 % of 8,455 advisory groups have no candidate fix at all (29.6 % no commit or pull-request reference, 0.9 % ambiguous, 0.4 % not on GitHub); my first estimate of 41 % counted records, not alias groups. Of a random 300, 42.3 % reached function symbols; the tensorflow family is 15 % of the dump and its fixes are C++. On the corpus, 32 % of alerts have no function symbols, and 63 (2.5 %) lost theirs because the function the fix edited does not exist in the installed version (`symbol_missing`). Tier T1 alone is useless (2 verifiable alerts on the corpus) and T3, the pull-request search, mapped 3 alerts and failed on 21. `results/mapping_coverage.csv`, `results/mapping_coverage_corpus.csv`.
- **Existing call-graph tools did not carry me.** On 84 micro-benchmark cases JARVIS finds 24 of 42 reachable cases and PyCG 21 (mine: 42, but I wrote the benchmark with the analysis, so that is a regression test); both say "unreachable" on all 13 dynamic cases because neither has an `unknown`. On 12 corpus repositories JARVIS ran on 11 and PyCG 0.0.8 on 1: it crashes with an `IndexError` inside its own code, which I reproduced outside my adapter; it also needs Python 3.10. `results/backends.csv`, `results/backends_micro_summary.csv`.
- **Parity with osv-scanner was 6 of 9 on my fixture lockfiles.** I skip unpinned requirements and constraint-only pins; osv-scanner turns `urllib3>=1.26` into a pin of `1.26`. On the real corpus it is 30 of 30. `results/parity_fixtures.csv`, `results/parity.csv`.
- **The first gold set run was 25 of 28 (89.3 %), under my 90 % bar.** Two extractor bugs (an insertion after a function's trailing blank line; an sdist that keeps its module under `lib/`) and one wrong expectation of mine. The set of 28 advisories is a regression test written by the extractor's author, not an accuracy estimate (`tests/test_gold.py`).
- **Early designs that broke on real data** (recorded in `PROGRESS.md`, no results file): keeping blobless git history reached 2.6 GB for tensorflow alone, and keeping depth-2 fix commits another 1 GB, so each fix is now fetched into a throw-away repository and only the diff is cached. The first corpus scan found two non-terminating cases (a `RecursionError` on gunicorn, and a tests-mode scan of mcp-agent that ran 2 h 45 min before I stopped it: exponential type inference in scipy code and a time budget that was checked only between nodes); fixed, with four tests.
- **A different coverage tracer changes what runs.** `COVERAGE_CORE=sysmon` was faster but turned 956 passing tests into 954 plus 2 failures on rich. I kept the default core (1.16x and 1.33x of plain pytest). `results/coverage_core.csv`.
- **Z fell from 83 to 76** when I noticed that 7 of the first positives were pytest itself, which every run executes. They are excluded now.

## 3. Tech Stack, APIs, and Other Resources

- **Languages and libraries.** Python 3.11 or newer; the product depends on one third-party package, `packaging`, and otherwise the standard library (`urllib`, `tomllib`, `ast`, `zipfile`, `tarfile`). Tests use `pytest` and `jsonschema`; the evaluation scripts use `coverage` 7.18.0, `matplotlib` and `pandas`.
- **Tools.** `uv` for environments, `git` to fetch fix commits, Docker for the ground-truth runs, and a GitHub composite action (`action.yml`) with `gh pr comment`.
- **External services.** osv.dev (advisories), github.com (fix commits, the GitHub search used to select repositories, the osv-scanner release download), pypi.org and files.pythonhosted.org (wheels and sdists, which are unpacked and never imported).
- **Data.**
  - The corpus: 30 open-source Python repositories (3,172 pins), listed with their frozen commits in `corpus/repos.json`. The repositories are fetched from GitHub by `eval/fetch_corpus.py`; their code is not redistributed here and each keeps its own licence.
  - OSV advisories: read from osv.dev at run time, plus the OSV PyPI dump (8,455 advisory groups) for the mapping-coverage measurement. They are not redistributed; the only recorded answers in the repository are the small ones the tests use (`fixtures/cache`, `tests/data`), and the advisory data keeps its own licence.
  - `tests/data/sarif-schema-2.1.0.json` is the SARIF 2.1.0 JSON schema from the OASIS SARIF technical committee (SHA-256 in `tests/data/README.md`); it is used only by `tests/test_sarif.py`.
  - `fixtures/cache` contains unpacked sources of jinja2 3.1.2 and markupsafe 2.1.3 (both BSD-3-Clause), used as test data.
- **Prior work I compare against or build on.**
  - osv-scanner v2.7.1: the baseline, a release binary with the SHA-256 checked, run as `scan source --no-resolve`; OSV does the version-range matching in both tools.
  - JARVIS (`jarviscg==0.1.0rc7`) and PyCG 0.0.8: published Python call-graph tools, compared in `results/backends.csv` and `results/backends_micro_summary.csv`; my own call graph is separate code.
  - `coverage` as the tracer for the automatic ground truth.
  - SARIF 2.1.0 for the report format.

## 4. Getting Started: Setup and Running Instructions

### Prerequisites

Python 3.11 or newer, `git` and `uv`. The scanner itself has no dependency except `packaging`. For the evaluation you also need Docker for the ground truth and network access to osv.dev, github.com, pypi.org and files.pythonhosted.org. I pinned heavy work to 3 cores with `taskset -c 5-7`; that is optional.

### Install, run the tests and the demo

Tests and the demo take a few seconds and need no network:

```
git clone https://github.com/dangnguyenducanh/reachability-scanner.git
cd reachability-scanner
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python -e '.[dev,eval]'
.venv/bin/python -m pytest -q
.venv/bin/reachscan scan fixtures/sample-repo --cache-dir fixtures/cache --offline --format sarif
.venv/bin/python eval/action_demo.py results/action_demo.md        # the Action on its fixture
```

Without `--cache-dir` and `--offline` the tool asks osv.dev, fetches the fix commits from GitHub and the wheels from PyPI, and caches them under `~/.cache/reachscan`.

### Reproduce the results

The evaluation (hours). `corpus/repos.json` holds the 30 accepted repositories at their frozen commits; `fetch_corpus.py` checks exactly those out. (`eval/select_repos.py` and `eval/run_corpus.py` re-run the selection itself, but `probe` resolves today's HEAD of every candidate, so that builds a different corpus.)

```
sh eval/fetch_osv_scanner.sh                                   # baseline binary, checksum checked
.venv/bin/python eval/fetch_corpus.py                          # the frozen commits
for r in $(.venv/bin/python -c "import json;print(*[x['full_name'] for x in json.load(open('corpus/repos.json')) if x['status']=='accepted'])"); do
  .venv/bin/python eval/ground_truth.py "$r"                   # per repository: install the locked wheels and run its tests in containers; background it
done
.venv/bin/python eval/scan_corpus.py                           # osv-scanner (median of 3), reachscan prod/tests, ablations
sh eval/build_backend_venvs.sh                                 # JARVIS and PyCG venvs
.venv/bin/python eval/compare_backends.py results/backends.csv --max 12
.venv/bin/python eval/evaluate.py --out results                # parity, alert reduction, soundness, ablations, timing, summary.json
.venv/bin/python eval/classify_fn.py results/false_negatives.csv
.venv/bin/python eval/reachable_unexecuted.py results/reachable_unexecuted.csv
.venv/bin/python eval/coverage_core.py results/coverage_core.csv Textualize/rich python-poetry/poetry
.venv/bin/python eval/time_reach.py results/timing_corpus.csv results/timing_corpus_labels.csv data/corpus/checkout/pallets__flask
.venv/bin/python eval/make_plots.py results
.venv/bin/python eval/readme_tables.py results/alerts_by_repo.csv results/per_repo_table.md
```

`PROGRESS.md` has the exact commands and numbers of each step, including the E1 mapping coverage run (`eval/mapping_coverage.py --sample 300`, about 17 minutes cold) and the fixture parity run (`eval/parity.py`). A re-run will give slightly different numbers: OSV and PyPI change, and the timings depend on the host (mine was a shared machine at load average 23 to 79).

## 5. How to Contribute and Report Issues

Open issues and pull requests on https://github.com/dangnguyenducanh/reachability-scanner.

Before opening a pull request, run the test suite from the repository root; it is the same command the CI workflow (`.github/workflows/ci.yml`) runs on Python 3.11 and 3.13:

```
.venv/bin/python -m pytest -q
```

The repository has no separate linter configuration. If a change touches a number in this README, it should still match the file under `results/` that produced it.

This is a security tool, so report a vulnerability in reachscan itself privately through GitHub security advisories ("Report a vulnerability" on the repository's Security tab), not in a public issue.

## 6. Conclusion and License

On this corpus reachscan removes about a sixth of osv-scanner's alerts, nearly all by checking markers and imports, which a lockfile reader could do without a call graph. The call graph's contribution is on the other side: it labels 454 alerts `reachable` with a witness path, and in the 76 cases where a test executed the vulnerable function it never said `unreachable`. The "kept 76 of 76" figure is mostly the work of `unknown`: the call graph alone found 71. How much is removed depends mostly on the hazard rule (9 % to 61 %), and I kept the cautious default.

### Limits

- **Python is dynamic.** The graph does not model descriptors other than `property`, metaclasses, `singledispatch`, `__getattr__` forwarding, monkey-patching, `exec`-defined code, instance attributes assigned outside `__init__`, or return values through several unannotated calls. C extensions and the standard library are leaves. Whatever I miss turns into `unknown` or into a missed edge; the list is in `DESIGN.md` section 8.
- **Only what a fix commit changed is "vulnerable".** A fix that adds a check in a caller, renames the function, touches only C code or has no public commit is invisible or unmapped; unmapped alerts stay `unknown` when the package is imported.
- **The ground truth is an under-approximation.** 76 positives in 55 advisory groups from one tracer on Python 3.12, all from fix tier T2, concentrated in a few packages (pypdf and soupsieve are 23 of 76). Soundness says nothing about vulnerable code that tests never run. 2 of 30 repositories (fastapi_mcp, click) had no recognised entry point and ran in the most generous `library` mode.
- **The corpus** is 23 `uv.lock`, 6 `poetry.lock` and 1 `requirements.txt` repository, with no GPU-framework projects, and the GitHub search had two result pages refused with HTTP 403 that I did not retry.
- **X depends on the hazard rule** (9 % to 61 %), and I chose the default for soundness, not for the headline.
- **Environment.** Pins are assumed installed on CPython 3.12 on Linux x86-64; markers are evaluated for that. Sdist-only dependencies use a layout guess (`src/`, `lib/`, else the top directory).
- **Not supported:** `Pipfile.lock`, `pdm.lock`, `pylock.toml`; a first run without network (there is no offline matcher against the OSV dump: it exits with code 3); other languages.
- **The Action** has not been run on GitHub (see section 2).

### License

MIT, see [LICENSE](LICENSE). Third-party data and code keeps its own licence: `fixtures/cache` contains unpacked sources of jinja2 3.1.2 (BSD-3-Clause) and markupsafe 2.1.3 (BSD-3-Clause), and `tests/data/sarif-schema-2.1.0.json` is the OASIS SARIF schema; both are test data.
