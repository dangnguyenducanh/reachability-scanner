# reachscan: specification

Reachability-aware dependency vulnerability scanner for Python projects.
Status: contract for the build. Section 15 splits the work into build steps.
Written 2026-12-10. All numbers marked "(measured)" were measured on this host while writing this spec; every other number is a target, not a result.

## 1. Goal and interview story

**Problem.** A dependency scanner such as osv-scanner reports every advisory whose affected version range contains a locked version. Most of those advisories concern functions the project never executes, so developers learn to ignore the list. Deciding whether the vulnerable code is reachable is the missing step.

**What I build.** `reachscan`, a CLI and GitHub Action for Python projects:

1. Read exact versions (direct and transitive) from `requirements.txt`, `poetry.lock`, `uv.lock`.
2. Ask OSV which advisories affect each version; for every advisory find the fix commit in the upstream git repository and take the Python functions the fix changed as the vulnerable symbols.
3. Build a static call graph from the project's entry points into the installed dependency sources and label every advisory `reachable`, `unreachable` or `unknown`. `unknown` is never hidden.
4. Report as table / JSON / SARIF, and as a PR comment for pull requests that add a reachable vulnerability.

**How I know it works.** I run it on 30 open-source Python repositories chosen by a written rule, run the repositories' own test suites under `coverage` in an isolated container, and treat "a test executed the vulnerable function" as automatic ground truth. I compare against osv-scanner on identical lockfiles. No label is checked by hand.

**Interview story (one minute).** "Scanners tell you a version is in range, not whether your code can reach the bug. I derive the vulnerable functions from the upstream fix commit, build a call graph from your entry points through your dependencies, and keep anything I cannot prove unreachable. To check myself without hand-labelling I executed the projects' test suites under a tracer and asked how often a function my tool called unreachable actually ran. The answer, and the cases where tests under-approximate real usage, are in the README."

**What I must be able to explain line by line:** the version-range matching done by OSV (not by me), the diff-hunk to function mapping, the import resolution and the three edge strengths in the call graph, the rule that turns unresolved dynamic constructs into `unknown`, and why tests give a lower bound on what is reachable.

## 2. Decisions and reasons

| # | Decision | Reason |
|---|---|---|
| D1 | The product is stdlib plus `packaging`. HTTP with `urllib`, TOML with `tomllib`, analysis with `ast`. | A tool other developers install should have one dependency. |
| D2 | The scanner itself runs on Python 3.13 for the evaluation (`.venv`, from `uv venv --python 3.13`); it supports >= 3.11. | `ast.parse` on 3.11 rejects PEP 695/701 syntax that locked dependencies already use. The host has 3.10 to 3.14 available (measured: `uv python list --only-installed`). |
| D3 | The call graph is my own AST analysis (module `callgraph.py`). JARVIS (`jarviscg==0.1.0rc7`) and PyCG (`pycg==0.0.8`) are compared against it in an experiment, not used as the engine. | PyCG 0.0.8 crashes on Python 3.11+ (measured: `ImportManagerError: Can't add edge to a non existing node` on a two-file project; works on 3.10), only analyses one package, and is archived. JARVIS runs on 3.13 and crosses package boundaries with `--decy` (measured: 2.4 s for a script calling `jinja2.Template.render`, 1167 nodes), but its output has no notion of unresolved dynamic constructs, which I need for `unknown`. I want to be able to explain every edge. |
| D4 | Advisory matching uses the OSV HTTP API (`/v1/querybatch`, `/v1/vulns/{id}`) with a persistent cache. The OSV PyPI dump (`PyPI/all.zip`, 38.6 MB, measured) is used only for the ecosystem-wide mapping-coverage experiment. | osv-scanner asks the same server, so version matching is identical and alert sets are comparable. The dump gives a reproducible, offline corpus for statistics. |
| D5 | Fix commits come from `git fetch --depth 2 origin <sha>` into a per-repo directory (measured: jinja `90457bbf...` fetched in 1.2 s, repo dir 424 KB). Plain git, no GitHub API. | The API allows 60 requests per hour unauthenticated, and no one's tokens may be used. GitHub allows fetching an arbitrary reachable SHA. |
| D6 | Vulnerable symbols = the old-side enclosing function (outermost def or method; nested defs fold into the parent) of every non-trivial changed line of a fix commit. | This is the code-centric method of Eclipse Steady/Vulas (Ponta et al., 2018/2020); it needs no manual curation. |
| D7 | Three labels plus a `basis`. Edges have two strengths. `reachable` needs a path of firm edges; a path that needs weak edges, or an unresolved construct that could plausibly reach the symbol, gives `unknown`. | "Conservative: unknown is never hidden." Keeps "reachable" claims defensible and "unreachable" claims sound under stated assumptions. |
| D8 | Static package sources come from unpacking wheels/sdists downloaded from PyPI (only `*.py`, `*.pyi`, `METADATA`, `RECORD`, `entry_points.txt`, `top_level.txt` are extracted). No install, no code execution. | Safe by construction, no venv needed for the scan, identical in the CLI and in the Action. |
| D9 | Ground truth: run each repository's tests in `python:3.12-slim` under `coverage`, `--network none`, locked versions installed from wheels only. Positive = a vulnerable function's body executed. | Nobody labels by hand, so the truth must come from execution. Docker with no network is the safe way to run third-party tests (they are untrusted code). Python 3.12 only: one interpreter keeps the corpus rule simple. |
| D10 | Two entry modes. `prod` (console scripts, `__main__`, web handlers) gives the alert-reduction number. `tests` (pytest/unittest tests, fixtures, conftest) is compared to the dynamic test ground truth. | The tracer observes what tests execute, so the matching static question is "reachable from the tests". Comparing a prod-entry graph with a test-driven trace would mix two different questions. |
| D11 | Baseline osv-scanner v2.7.1, official release binary, SHA-256 verified (`fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8` for `osv-scanner_linux_amd64`, from the release's `osv-scanner_SHA256SUMS`, measured). Run with `--no-resolve`. | Official binary is reproducible and avoids a Go build on a loaded host. `--no-resolve` makes it read the lockfile as is, like my inventory. |
| D12 | Repository selection is pre-registered in section 6.2 (hash order, quotas, filters) and frozen in `corpus/repos.json` with commit SHAs before any result is looked at. | Prevents choosing repos that flatter the tool. |
| D13 | CLI name `reachscan`, package `src/reachscan/`. Flat module names, no sub-packages. | Small enough to read end to end. |
| D14 | No LLM, no GPU anywhere (`CUDA_VISIBLE_DEVICES=""`). | Scope decision for this project; everything is deterministic. |

## 3. Architecture and components

```mermaid
flowchart LR
  L[lockfiles<br/>requirements.txt / poetry.lock / uv.lock] --> INV[inventory.py]
  INV --> OSVC[osv.py<br/>querybatch + vulns cache]
  OSVC --> FIX[fixes.py<br/>fix commit finder, git fetch]
  FIX --> SYM[symbols.py<br/>diff hunks to functions]
  INV --> SRC[sources.py<br/>unpack wheels / sdists from PyPI]
  SRC --> CG[callgraph.py<br/>import closure, symbol tables, edges]
  PRJ[project source + entry points<br/>entrypoints.py] --> CG
  SYM --> LAB[label.py<br/>reachable / unknown / unreachable]
  CG --> LAB
  LAB --> REP[report.py<br/>table, JSON, SARIF]
  REP --> ACT[action: reachscan diff + PR comment]
  subgraph eval[evaluation, host + container]
    SEL[select_repos.py] --> GT[ground_truth.py<br/>docker run, coverage, --network none]
    GT --> CMP[evaluate.py<br/>join labels, osv-scanner, ground truth]
    BASE[run_osv_scanner.py] --> CMP
  end
  LAB --> CMP
```

| Module (`src/reachscan/`) | Responsibility | Input -> output |
|---|---|---|
| `inventory.py` | Parse the three lockfile formats. Normalise names (PEP 503). Record direct/transitive, markers, groups, line number. | lockfile path -> `list[Pkg]` and a dependency graph |
| `osv.py` | `querybatch` in chunks of 500 with pagination, `/v1/vulns/{id}`, on-disk cache, alias grouping (union-find), affected-range data for the queried package. | `Pkg` list -> `list[AlertGroup]` |
| `fixes.py` | For each advisory, find fix commits (tiers T1 to T3, section 5.3), fetch them with plain git, return the changed files and hunks. | `AlertGroup` -> `FixInfo` |
| `symbols.py` | Parse old-side file with `ast`, map changed lines to qualified function names, classify trivial hunks, map repository paths to installed module names. | `FixInfo` + `PackageSource` -> `list[Symbol]` |
| `sources.py` | Download and safely unpack the wheel or sdist of each pinned version; build the module search path. | `Pkg` -> directory tree under `data/pkgsrc/` |
| `entrypoints.py` | Find entry points of the project (modes `prod`, `tests`, `library`, `manual`). | project dir -> `list[EntryRef]` |
| `callgraph.py` | Import closure, per-module symbol tables, class table, edges with strengths, hazards. | entries + module roots -> `Graph` |
| `label.py` | Decide the label, basis and witness path per alert. | `Graph` + symbols -> labels |
| `report.py` | Table, JSON (schema in 10.1), SARIF 2.1.0. | labels -> text/JSON/SARIF |
| `diffmode.py` | Compare two scans (base and head), list alerts that are new and reachable or unknown, render a Markdown comment. | two JSON scans -> comment |
| `cli.py` | `scan`, `inventory`, `explain`, `diff`. | argv |

Evaluation scripts live in `eval/` (section 9). They import `reachscan` as a library.

## 4. Data and targets

### 4.1 Sources, sizes, licences, fallbacks

| Source | Use | Size / limit (measured where stated) | Licence | Reachable now (measured) | Fallback |
|---|---|---|---|---|---|
| OSV API `https://api.osv.dev/v1/querybatch`, `/v1/vulns/{id}` | advisories per package version | jinja2==2.4.1 returns 18 ids that collapse into fewer groups through aliases (GHSA, PYSEC, CVE) | OSV data CC-BY 4.0 / CC0 per source | yes (POST 200) | on failure use the cached JSON; on first-run failure use the PyPI dump matched with `packaging.specifiers`/`Version` against `ECOSYSTEM` ranges and the explicit `versions` list (flag `matching=local`) |
| OSV PyPI dump `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` | experiment E1 (mapping coverage) | 38,629,339 bytes, 27,243 records on 2026-12-10 | as above | yes | none needed; E1 is skipped and reported as skipped |
| PyPI JSON `https://pypi.org/pypi/<name>/<version>/json` and files.pythonhosted.org | wheel/sdist sources | per package a few MB; total budget 1.5 GB in `data/pkgsrc/` | per package | yes | skip the package, label its alerts `unknown` with basis `source-unavailable` |
| GitHub over git (`git fetch --depth 2 origin <sha>`, blobless history for tier T3) | fix commits | one commit about 0.5 MB; budget 1.5 GB in `data/git/` | per repo | yes | alert gets mapping `none` with reason `fetch_failed` |
| GitHub search API (candidate repos) | repo selection only | 10 requests per minute unauthenticated; budget <= 30 requests, cached, 7 s apart | n/a | yes (HTTP 200, `x-ratelimit-limit: 10`) | `corpus/seed_candidates.txt`, a committed list (section 6.2) |
| osv-scanner v2.7.1 release binary | baseline | about 30 MB | Apache-2.0 | yes (release URL 200, SHA256SUMS fetched) | `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1` with `$E/bin/go` |
| `python:3.12-slim` image | ground-truth container | already present locally (119 MB, measured); Docker Hub official image | PSF + Debian | yes | none needed |
| `jarviscg==0.1.0rc7`, `pycg==0.0.8` from PyPI | call-graph comparison (E5) | small | Apache-2.0 / MIT-style per project | yes | experiment E5 reports which tool could not run and why |

### 4.2 Homework measurements that shape the design (reproduced by experiment E1)

From the OSV PyPI dump of 2026-12-10 (computed with a throwaway script, to be replaced by the committed `eval/mapping_coverage.py`):

- 27,243 records; 12,169 are `MAL-` (malware, no vulnerable function), 8,025 `PYSEC`, 7,037 `GHSA`, 12 `OSV`.
- Excluding `MAL-` and withdrawn: 14,453 advisories. 8,527 (59.0 %) carry a GitHub commit URL in `references` or a `GIT` range. So up to 41 % cannot be mapped by tier T1/T2 and need T3 or are reported `unmapped`. This is a hard ceiling on function-level precision and is reported, not hidden.
- Pull-request URLs are a further source (3,293 records carry one, counted before removing `MAL-`; E1 recomputes it on the non-MAL set), used by tier T3.
- No record carries pre-computed affected functions: the `affected[].ecosystem_specific` key `imports` appears 2 times in 14,453 records. The function mapping is therefore my work, not data I can read.
- Query matching is server side: for `jinja2==2.4.1` the API returns 18 ids that are aliases of fewer real issues, so alias grouping is mandatory for any alert count.

### 4.3 Local data layout (`data/`, gitignored, <= 10 GB)

```
data/osv/query/<name>@<version>.json        # querybatch answer per package version (with fetched_at)
data/osv/vulns/<id>.json                    # full OSV record
data/osv/pypi-all-2026-12-10.zip            # E1 only
data/git/<owner>__<repo>/                   # git init + fetched shas, blobless history only for T3
data/fixes/<advisory-group-id>.json         # mapping result (tier, commits, symbols or unmapped reason)
data/pkgsrc/<name>/<version>/               # unpacked *.py etc., plus .manifest.json (file name, sha256 from PyPI)
data/ast-cache/<sha256-of-file>.pkl         # per-file symbol summary (speeds up reruns)
data/corpus/<owner>__<repo>/                # shallow checkout at the frozen SHA
data/venvs/<id>/                            # ground-truth venvs (hardlinked from the uv cache)
data/uv-cache/                              # shared cache so venvs cost little disk
data/gt/<id>/                               # coverage data and executed.json per repo
data/bin/osv-scanner                        # verified baseline binary
```

## 5. Method

Every algorithm below names its source. Where I invent a rule I say so and give the reason.

### 5.1 Inventory (milestone 1)

Output: `Pkg(name, version, direct, lockfile, line, markers, groups, depends_on)`. Names are normalised with PEP 503 (`re.sub(r"[-_.]+", "-", n).lower()`).

- **`requirements.txt`**: one requirement per logical line (join `\` continuations, drop `#` comments, ignore `--hash=` and other options after the specifier). Accept only `name[extras]==version` and `===`; evaluate nothing else. `-r file` and `-c file` are followed relative to the including file (cycle guard). `-e`, `git+`, URL and local-path requirements and unpinned specifiers go to `inventory.skipped` with a reason and are printed, never silently dropped. Environment markers (`; python_version < "3.9"`) are kept as text. All entries are `direct = unknown` (a flat file cannot say) and reported as `direct: null`.
- **`poetry.lock`**: `tomllib`. Each `[[package]]` has `name`, `version`, optional `[package.source]` (skip `type` in `git`, `directory`, `url`, `file`; keep `legacy` only if its url is PyPI), `[package.dependencies]` (edges), Poetry 2 `groups`. Direct dependencies come from the sibling `pyproject.toml` (`[project].dependencies` and `[tool.poetry].dependencies`/groups); if absent, `direct: null`.
- **`uv.lock`**: `tomllib`. `[[package]]` with `name`, `version` (absent for the project itself and virtual sources), `source` (`registry` = PyPI is kept; `editable`, `virtual`, `path`, `git`, `url` are skipped or are the root), `dependencies` entries `{name, marker?}`, `optional-dependencies`, `dev-dependencies`. The root is the package whose source is `editable = "."` or `virtual = "."`; its dependencies are the direct set.
- Line numbers: for TOML files scan the raw text for `name = "<n>"` lines inside `[[package]]` blocks to get the line of each package (used by SARIF).
- Reverse dependency map `dependents[name]` is built from `depends_on` and used by the hazard rule (5.8).
- Markers are not evaluated for alert counting (osv-scanner does not either). They are evaluated for the ground-truth install with the environment `python_full_version=3.12.x, sys_platform=linux, platform_machine=x86_64, implementation_name=cpython` using `packaging.markers.Marker.evaluate`. Pins whose marker is false are labelled `unreachable` with basis `not-installed` (separately counted in results, because that reduction does not come from the call graph).
- Not supported (documented limitation, osv-scanner supports them): `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `setup.py`/`pyproject` ranges without a lock.

### 5.2 Advisories (milestone 2, first half)

1. Query `POST /v1/querybatch` with `{"package": {"name", "ecosystem": "PyPI"}, "version"}` per pinned package, 500 queries per request; follow `next_page_token` until none. Matching of versions against ranges is done by the server (PEP 440 ordering); I never re-implement it (except the offline fallback in 4.1).
2. Fetch every returned id with `GET /v1/vulns/{id}` unless cached.
3. Drop records with `withdrawn`. Records with id prefix `MAL-` are kept as alerts with label `not_applicable`, basis `malware`, and are never suppressed.
4. Alias grouping: union-find over `id` and `aliases` of the records returned for the same `name@version`. The group id is the first present of GHSA, PYSEC, CVE, then the lexicographically first id. osv-scanner groups the same way, which keeps alert counts comparable.
5. Per group keep: ids, aliases, summary, severity (`database_specific.severity`, else the CVSS vector string), fixed versions of this package (`events[].fixed` of ECOSYSTEM ranges whose `affected[].package` matches), references.
6. Cache: a request is never repeated if its cache file exists; `--refresh` ignores the cache; `--offline` fails with exit code 3 on a cache miss. A test asserts that a second identical run performs zero HTTP requests.

### 5.3 Fix commit finder (milestone 2, second half)

Tiers are tried in order; the tier that produced the commits is recorded in the output.

- **T1, GIT ranges.** `affected[].ranges[]` with `type: "GIT"`: `repo` plus `events[].fixed` (a SHA).
- **T2, commit references.** `references[]` of type `FIX` first, then `WEB`, whose URL matches `https://github.com/<o>/<r>/commit/<sha>` or `.../pull/<n>/commits/<sha>` (7 to 40 hex characters; abbreviated SHAs are resolved after fetch with `git rev-parse`). For `WEB` URLs accept only repositories whose name equals the package name (normalised), or which also appears in a `PACKAGE`/`GIT` reference of the same record; otherwise `ambiguous` and skipped.
- **T3, pull request references.** A `https://github.com/<o>/<r>/pull/<n>` URL: fetch the blobless default-branch history (`git fetch --filter=blob:none --no-tags origin HEAD`, once per repo) and search `git log --format=%H --grep="(#<n>)"` and `--grep="Merge pull request #<n> "`. One match gives the commit; none or several give `unmapped` (reason `pr_not_found`/`pr_ambiguous`). This is my own heuristic; it works for squash and merge-commit workflows and is measured separately.
- **No tier matches**: `unmapped` with a reason from the closed set `no_ref`, `non_github`, `fetch_failed`, `pr_not_found`, `pr_ambiguous`, `ambiguous`, `no_py_changes`, `only_tests_or_docs`.

Fetching: `git init` the repo directory once; `git fetch --depth 2 origin <sha>`; the diff is `git diff -U0 --no-renames <sha>^1 <sha> -- '*.py'`. For a merge commit the first parent is used. Timeout 60 s per fetch; at most 4 retries with backoff for HTTP 5xx. Never run any hook or code from the fetched repository; set `GIT_TERMINAL_PROMPT=0` and `-c protocol.file.allow=never`.

Results are written to `data/fixes/<group-id>.json` so a rerun costs no network.

### 5.4 Vulnerable symbols (symbols.py)

Input: for each changed `.py` file the old-side source (`git show <sha>^1:<path>`) and the list of hunks `(old_start, old_count, new_start, new_count)` from `@@ -a,b +c,d @@`.

1. **Skip files** whose path matches `(^|/)(tests?|testing|docs?|examples?|benchmarks?)(/|$)`, `(^|/)test_[^/]*\.py$`, `_test\.py$`, `conftest\.py$`, or is `setup.py`. If nothing is left the reason is `only_tests_or_docs`; if the commit touched no `.py` file at all, `no_py_changes` (this is the case for fixes in C extensions or in non-Python files).
2. **Old lines of a hunk**: `a .. a+b-1`; for a pure insertion (`b == 0`) git gives the line after which text is inserted, so use `[a, a+1]`.
3. **Trivial lines** are removed before mapping: blank lines, comment-only lines (use `tokenize` on the old file), and lines belonging to docstring statements (first `Expr(Constant(str))` of a module, class or function body). A hunk whose changed old lines are all trivial and whose new side adds only comments/docstrings is dropped. Import-only hunks are kept (a changed import can matter) but flagged `import_only`.
4. **Enclosing function**: walk the old-side AST; collect `FunctionDef`/`AsyncFunctionDef` with `lineno..end_lineno` (use `min(decorator linenos)` as start), qualified as `Class.method` or `func`. Functions nested inside functions are not separate symbols: the outermost def owns the lines. The symbol of a line is the innermost *outermost-def* span that contains it.
5. **Lines outside any def**: if the hunk deletes or modifies old lines at module or class-body level, the symbol is `module` kind (`<module>` of that file; for class-body lines, `<module>` as well). A hunk that only inserts new top-level definitions (no deleted old lines at module level) produces no symbol; the callers changed by the same commit carry the evidence. Module-kind symbols have `confidence = module-only` and are counted separately in the results because "the module was imported" is a weak proof of exposure (a ReDoS fix that edits a module-level regex is the typical case).
6. **Map to installed module**: take the repository path `src/jinja2/filters.py`, try its suffixes from longest to shortest (`src/jinja2/filters.py`, `jinja2/filters.py`) against the file list of the unpacked distribution (`RECORD` or the walked tree); the first hit gives the module `jinja2.filters`. No hit means the file is not in the shipped dist (docs, examples, build helpers): drop it; if all files are dropped the reason is `not_in_dist`.
7. **Check against the installed version** (the commit may be newer than the installed version): parse the installed file and look up the qualified name. Missing -> symbol marked `symbol_missing` and not used. Present -> compute `verified`: at least half of the non-trivial *deleted* old lines (whitespace-normalised) occur in the installed function's source; otherwise `name-only`. Both count as vulnerable symbols; `verified` is reported as a quality column.
8. **Broad fixes**: if a fix maps to more than 15 functions, keep them all but set `broad_fix = true` (refactors inflate the symbol set; ablation E6 drops them).

Worked example (verified while writing this spec): `PYSEC-2026-1471` lists `https://github.com/pallets/jinja/commit/90457bbf33b8662926ae65cdde4c4c32e756e403` as `FIX`. `git fetch --depth 2` and `git diff -U0` touch `src/jinja2/filters.py` and a test file. The old-side AST maps the changed lines to `do_attr` (the `|attr` filter; the advisory, GHSA-cpwx-vrp4-4pq7 / CVE-2025-27516, is a sandbox breakout through the attr filter selecting the `format` method, fixed in Jinja 3.1.6; the commit message is "attr filter uses env.getattr"); the one insertion at module level yields no symbol. Result: one symbol `jinja2.filters:do_attr`, tier T2.

### 5.5 Package sources (sources.py)

For each pinned `name==version`: `GET https://pypi.org/pypi/<name>/<version>/json`; prefer a `py3-none-any` wheel, then a CPython 3.12 `manylinux` x86-64 wheel, then any wheel, then the sdist. Verify the SHA-256 given by PyPI. Extract only members whose name ends in `.py`, `.pyi`, or is `METADATA`, `RECORD`, `entry_points.txt`, `top_level.txt`, rejecting absolute paths, `..` components and symlinks, with a 300 MB total and 20 MB per-member limit (zip-slip guard, with a unit test). Wheels unpack to a site-packages-like root. For sdists the roots are guessed (`<top>/src` if it contains packages, else `<top>`) and the manifest records `layout: "sdist-guess"`; results that depend on such a root carry that flag. Nothing from these archives is ever imported or executed by the scanner.

### 5.6 Call graph (callgraph.py)

Goal: a function-level graph, whole program, from entry points through project code and the unpacked dependencies. Design follows the assignment-relation idea of PyCG (Salis et al., ICSE 2021) in a simplified, flow-insensitive form, plus the class-hierarchy idea of CHA. I do not try to be as precise as JARVIS (Yan et al., 2023, flow-sensitive type graph); the price is more `unknown`, which is the safe direction.

**Nodes.** `module:<dotted>` (the module body, executed on import), `func:<dotted>:<qualname>` for each top-level function and each method (nested defs fold into the outermost def). Classes are symbol-table entries, not nodes.

**Phase 0, roots and parse set.** Module search roots, in order: project roots (repo root, `src/`, packages found via `[tool.setuptools]`/`[tool.poetry].packages`; when `entries=tests`, also the test directories), then the unpacked distribution roots of all pinned packages. Parse set = import closure from the entry modules over *all* `import` statements in every parsed module (including inside functions and `try/except`, both sides of `sys.version_info`/`sys.platform` conditions; excluding bodies of `if TYPE_CHECKING:`), resolved to files in the roots; stdlib and unresolved modules are leaves. PEP 420 namespace packages are supported. Phase 0 over-approximates what is imported; phase 2 decides what is actually reached. Parsing is cached per file hash in `data/ast-cache/`. Files that fail `ast.parse` are recorded in `graph.parse_errors` and make alerts of that distribution `unknown` (basis `parse-error`) if the distribution is reached.

**Phase 1, symbol tables** (one pass per parsed module): imports (`import a.b`, `import a.b as c`, `from x import y [as z]`, relative imports, `from m import *` honouring `__all__`, re-exports through `__init__.py`, resolved lazily with a cycle guard); top-level `def`/`class`; simple aliases `f = g`, `f = mod.attr`; class table with bases (resolved through symbol tables), methods, class attributes, instance attribute types from `self.x = Cls(...)` or annotations in `__init__`; decorators; `__all__`.

**Phase 2, reachability from the entries** (worklist over nodes). Processing a node resolves every construct in its body:

| Construct | Edge | Strength |
|---|---|---|
| `f(...)` where `f` resolves through scopes/imports/aliases to a unique function | node -> `func` | firm |
| `mod.f(...)`, `pkg.sub.f(...)` through import bindings and re-exports | node -> `func` | firm |
| `Cls(...)` | node -> `Cls.__init__` and `Cls.__new__` found along the MRO (DFS linearisation of resolved bases) | firm |
| `self.m(...)`, `cls.m(...)`, `super().m(...)` | `m` looked up in the MRO of the enclosing class, plus every override in known subclasses (CHA over the parse set) | firm |
| `x.m(...)` where the type of `x` is known: constructor assignment in the same function (`x = Cls(...)`), parameter/variable/return annotations naming a resolvable class, `with Cls(...) as x`, `self.attr` typed in the class table | method lookup on that class as above | firm |
| `x.m(...)` with unknown receiver type | candidates = every method named `m` in the parse set; if 1 to 20 candidates: edges to all | **weak** |
| the same with more than 20 candidates | no edges; record the name in `node.megamorphic` | hazard (5.7) |
| function or method *referenced* without a call in code of the node (argument, dict/list value, assignment, return, decorator argument, `Thread(target=f)`, `executor.submit(f)`, `app.route(...)(f)`) | node -> that function ("address taken") | firm |
| `@deco` on `def f` | `module` (or enclosing node) -> `deco`; and a reference edge to `f` | firm |
| `import x` / `from x import y` executed by the node | node -> `module:x` and `module:` of every parent package (`__init__.py`); for `from x import y` where `y` is a submodule also `module:x.y` | firm |
| a `module:` node executing | edges for its top-level statements, class bodies and decorators exactly like a function body | firm |
| `await`, `yield`, comprehensions, lambdas | lambdas and comprehensions are part of the enclosing node | firm |

Not modelled (documented limitations, each listed in the README "Limits" with its effect): operator and protocol dunders (`__add__`, `__getitem__`, `__iter__`, `__enter__`, `__call__` on instances), descriptors and `property` getters invoked by attribute access, metaclasses, `functools.singledispatch`, `__getattr__` forwarding, `exec`-defined code, monkey-patching of other modules, C extensions and the stdlib (they are leaves; callbacks into project code are covered by "address taken" edges). Two of these can hide an edge from reachable code to a vulnerable function (a `property` or `__enter__` implemented in a dependency). Mitigation: ablation E6 measures how many dynamic positives are missed *because* of each kind, found through the false-negative investigation in 6.4.

**Entry node semantics.** An entry is a function node or a module node. Starting the worklist at an entry marks it reached; reached `module:` nodes are those executed by imports from reached code.

**Witness path.** BFS parent pointers from the entries give, for each reached node, one shortest path; reports and SARIF `codeFlows` print it. Firm paths are searched first; the weak-edge search is run only if no firm path exists.

**Budgets.** Stop with `unknown` (basis `budget`) if more than 2,000,000 edges or 600 s wall per scan. Targets: typical project with 100 pinned packages scans in under 60 s warm and under 5 min cold excluding downloads; measured and reported in E7.

### 5.7 Entry points (entrypoints.py)

Modes (`--entries`):

- `prod` (default). Union of: console scripts (`[project.scripts]`, `[tool.poetry.scripts]`, `setup.cfg [options.entry_points]`, `setup.py` `entry_points=` by `ast` literal evaluation only) resolved to `module:func`; every `__main__.py`; every `if __name__ == "__main__":` block in project files (module node, flagged `script`); Django `manage.py`, `wsgi.py`, `asgi.py` and `urls.py`; functions decorated with an attribute named `route, get, post, put, delete, patch, head, options, websocket, api_route, middleware, errorhandler, before_request, after_request, command, group, callback, task, shared_task, on_event, listener`; click/typer commands. If none of these exists the mode falls back to `library`.
- `library`: every public (no leading underscore) top-level function, class and method of the project's top-level packages, plus `__all__` members. Reported as `entries.mode = "library"` because it over-approximates what callers use.
- `tests`: modules matching `test_*.py`/`*_test.py`/`conftest.py` under test directories; functions `test_*`, classes `Test*` methods `test_*`, `unittest.TestCase` subclasses (`test*`, `setUp`, `tearDown`, `setUpClass`, `tearDownClass`), and every function decorated `pytest.fixture` (all fixtures are treated as entries; over-approximation). Plugin hooks `pytest_*` in conftest are entries.
- `manual`: `--entry module:func` (repeatable).

Entry detection never imports or executes project code.

### 5.8 Labels (label.py)

Per alert group with at least one symbol after 5.4 (symbols resolved to graph nodes: `func:` or `module:`):

```
if package marker false for the target env                     -> unreachable, basis=not-installed
if MAL-                                                        -> not_applicable, basis=malware
if mapping failed (no symbols):
    if no module of the vulnerable distribution is reached     -> unreachable, basis=package-not-imported   (only if no hazard H1 or H2 below)
    else                                                       -> unknown, basis=unmapped-imported
if a symbol node is reached by a firm path                     -> reachable, basis=symbol-path, witness=path
elif reached only when weak edges are allowed                  -> unknown, basis=symbol-weak-path, witness=path
elif a hazard applies                                          -> unknown, basis=hazard:<kind>
elif the symbols are module-kind and the module is reached     -> reachable, basis=module-imported (confidence=module-only)
else                                                           -> unreachable, basis=no-path
```

Hazards, evaluated only over reached nodes (this is my rule, designed to keep `unknown` meaningful instead of universal):

- **H1, dynamic import.** A reached node in project code, or in the vulnerable distribution, or in a direct dependent of the vulnerable distribution (from `dependents`), calls `importlib.import_module(x)`, `__import__(x)`, `pkgutil.iter_modules/walk_packages` or `importlib.metadata.entry_points()/pkg_resources.iter_entry_points/load_entry_point` with a non-constant argument, or a constant argument that names the vulnerable distribution's modules or an entry-point group the vulnerable distribution registers (read from its `entry_points.txt`).
- **H2, dynamic attribute or code.** A reached node in the same three regions as H1 uses `getattr/setattr/hasattr` with a non-constant name on a non-`self` object, `globals()[...]`, `vars(...)[...]`, `eval`, `exec`, `compile`, or `type(...)` class creation with computed bases.
- **H3, megamorphic dispatch.** A reached node has an unresolved receiver call to a method name in `node.megamorphic` equal to the simple name of a vulnerable method.
- **H4, parse errors or unavailable sources** in the vulnerable distribution (basis `parse-error`, `source-unavailable`).

Kept alerts = `reachable` + `unknown` + `not_applicable`. Suppressed = `unreachable`. The tool exits non-zero according to `--fail-on {reachable,unknown,any,none}` (default `reachable`).

### 5.9 Dynamic ground truth (ground_truth.py)

For each corpus repository:

1. **Pins file.** From the repo's lockfile with the inventory code, drop pins whose marker is false for the Python 3.12 Linux environment, write `pins.txt` (`name==version` lines).
2. **Install, with network, no project code executed.** `docker run --rm --name reachability-scanner-gt-<id>-install --user $(id -u):$(id -g) --cpuset-cpus 5-7 --memory 6g --cap-drop ALL --security-opt no-new-privileges -v <uv-binary>:/usr/local/bin/uv:ro -v <repo>/data:/data -e HOME=/tmp -e UV_CACHE_DIR=/data/uv-cache -e UV_PYTHON_PREFERENCE=only-system -e UV_NO_CONFIG=1 python:3.12-slim sh -c 'uv venv /data/venvs/<id> && uv pip install --python /data/venvs/<id>/bin/python --no-deps --only-binary :all: -r /data/venvs/<id>.pins.txt'` (verified working on this host with the same flags, hardlinks across the bind mount, venv usable afterwards). If the batch fails, install package by package and record `install_failed: [...]`. Then `uv pip install --no-deps` for `eval/requirements-gt.txt` entries absent from the lock. The project itself is not installed (that would run its build backend); the checkout and its `src/` are put on `PYTHONPATH`.
3. **Run the tests, no network.** `docker run --rm --network none --name reachability-scanner-gt-<id> --cpuset-cpus 5-7 --memory 6g --pids-limit 512 --cap-drop ALL --security-opt no-new-privileges --user ... -v data/venvs/<id>:/venv:ro -v data/work/<id>:/work -v data/gt/<id>:/out -e PYTHONPATH=/work/repo:/work/repo/src -e PYTHONDONTWRITEBYTECODE=1 -e COVERAGE_RCFILE=/out/coveragerc --tmpfs /tmp:rw,size=1g python:3.12-slim timeout 1500 /venv/bin/python -m coverage run -m pytest -p no:cacheprovider --timeout=120 -q`. `/work/repo` is a fresh copy of the frozen checkout. Wall limit 25 minutes per repo. `coveragerc`: `[run] data_file=/out/.coverage`, `include=/venv/lib/python3.12/site-packages/*,/work/repo/*`, `patch=subprocess`, `concurrency=multiprocessing,thread`, `branch=False`, `parallel=False`. Use `COVERAGE_CORE=sysmon` if the default core makes a run more than 3x slower than a plain pytest run (measure once on two repos and write the choice in PROGRESS).
4. **Extract.** On the host, `coverage.CoverageData` reads `.coverage`; write `executed.json` = `{path relative to site-packages or repo: [line, ...]}`; delete the venv and work copy of a repo only after its static scans are finished (disk budget).
5. **Executed(symbol).** For a function symbol: the set of `ast.stmt` line numbers inside the function body (excluding the `def` and decorator lines and a leading docstring) intersects the executed lines of its file. For a `module` symbol: the file has at least one executed line (that is, the module was imported while traced).
6. **Smoke driver (secondary).** For each console script and `__main__`, run `<cmd> --help` under the same tracer in a separate coverage file; report ground truth `tests` and `tests+smoke` separately. Primary numbers use `tests` only.

What the ground truth is, and is not: a positive is a proof that the vulnerable function executes in at least one test of this project at the locked versions, so a positive that the static analysis calls `unreachable` is a definite error in the tool. A negative proves nothing (tests under-approximate real use), so precision of `reachable` can only be reported as a lower bound.

### 5.10 PR diff mode and the Action (milestone 5)

`reachscan diff --base <scan.json|ref> --head <scan.json|path>` lists alerts in `head` with label `reachable` (or `unknown` with `--include-unknown`) whose group id + package is not a kept alert in `base`; Markdown comment lists id, package@version, label, basis, witness path (at most 10 frames), fixed versions. Exit code 1 if the list is non-empty and `--fail-on` says so.

`action.yml` is a composite action: inputs `lockfile`, `entries`, `fail-on`, `comment` (true/false), `sarif-path`; steps: `actions/checkout` is the caller's job; `pip install ${{ github.action_path }}`; run `reachscan scan` on the base ref (checked out into a temporary worktree by `git worktree add`) and on head; run `reachscan diff`; if `comment` is true and the event is `pull_request`, post the comment with `gh pr comment --body-file` (`GITHUB_TOKEN`, needs `pull-requests: write`); write the comment also to `$GITHUB_STEP_SUMMARY`; leave the SARIF file for `github/codeql-action/upload-sarif` (shown in the example workflow, not required). `action/entrypoint.py` holds the logic so it can run locally; it reads `GITHUB_EVENT_PATH`, `GITHUB_BASE_REF`, `GITHUB_WORKSPACE`, `INPUT_*`, and with `REACHSCAN_DRY_RUN=1` writes the comment to a file instead of calling `gh`. Not published to the Marketplace.

## 6. Evaluation

### 6.1 Questions

1. How many alerts does `reachscan` remove compared with osv-scanner on the same lockfiles (production entry points)?
2. Of the vulnerable functions that tests really execute, how many does the tool keep (soundness, test entry points)?
3. How much of the removal comes from the call graph and how much from `not-installed`/`package-not-imported`?
4. How often can the fix be mapped to functions at all, per tier?
5. Cost: run time, per phase, cold and warm cache.
6. Own call graph versus JARVIS and PyCG: speed and agreement.

### 6.2 Repository selection rule (pre-registered)

Goal: 30 repositories whose pinned lockfile contains vulnerable versions, that have a runnable test suite, so every number is measurable. N may end below 30 if the pool runs out; N is reported as measured.

1. **Pool.** Union of (a) GitHub repository search `language:Python stars:>=300 pushed:>=2024-01-01 size:<=150000` (size in KB) sorted by stars, pages 1 to 10, plus the same query sorted by `updated` pages 1 to 5, at most 30 search requests, results cached to `corpus/candidates.json`; (b) `corpus/seed_candidates.txt`, committed before the search runs, containing repos that I probed and that expose a lockfile at the root (measured via `raw.githubusercontent.com` on 2026-12-10): `fastapi/full-stack-fastapi-template` (uv.lock), `paperless-ngx/paperless-ngx` (uv.lock), `mealie-recipes/mealie` (uv.lock), `getsentry/sentry` (uv.lock), `python-poetry/poetry` (poetry.lock), `Textualize/textual` (uv.lock and poetry.lock), `beetbox/beets` (uv.lock), `zulip/zulip` (uv.lock), `saleor/saleor` (uv.lock), `apache/airflow` (uv.lock), `pydantic/pydantic-ai` (uv.lock), `browser-use/browser-use` (uv.lock), `open-webui/open-webui` (uv.lock), `healthchecks/healthchecks` (requirements.txt), `searxng/searxng` (requirements.txt), `netbox-community/netbox` (requirements.txt), `home-assistant/core` (requirements.txt). Several of these are too large or need services (Postgres, Redis); the filters below drop them mechanically.
2. **Probe** (no API): `git clone --depth 1 --filter=blob:none --no-checkout`, `git ls-tree` at the root and at depth 1 for `uv.lock`, `poetry.lock`, `requirements.txt` (`requirements/*.txt` and `backend/` are not searched in the first pass; a second pass looks at `backend/`, `server/`, `app/` if the first pass found none). Record the commit SHA of `HEAD`.
3. **Filters, applied in this order** and each rejection counted in `corpus/selection_log.csv`: a lockfile of a supported format; for `requirements.txt` at least 80 % of requirement lines pinned with `==` and at least 10 pins; Python-version-compatible with 3.12 (`requires-python` accepts 3.12, or none given); at least 2 distinct non-malware alert groups from OSV on the locked versions; a test directory with at least 20 test functions found by `ast`; the container install installs at least 90 % of the markers-true pins from wheels; the test run produces at least 20 passed tests inside the time limit without network and without services.
4. **Order and quotas.** Surviving candidates are sorted by `sha256("reachscan-2026-12" + full_name)` ascending. Pass 1 walks the list and accepts a candidate if fewer than 10 repos of its lockfile format (`uv.lock`, `poetry.lock`, `requirements.txt`) are accepted and fewer than 3 repos of its owner are accepted. Pass 2, only if fewer than 30 are accepted, walks the remaining candidates in the same order with the owner cap only. A repo with several lockfile formats counts for the format of the first of `uv.lock`, `poetry.lock`, `requirements.txt` it has.
5. **Freeze.** `corpus/repos.json`: `full_name`, `commit`, `lockfile paths`, `format`, `selection_rank`, `date`, and the test outcome. It is committed before the first evaluation result is generated. A repo that fails later (for example because tests crash) stays in the file with `status` and is replaced only by the next candidate in the sorted order, with the replacement written to `PROGRESS.md`.
6. **If Z is too small** (fewer than 20 dynamically executed alerts after 30 repos, see 7): extend the walk to 60 repos in the same order and report the final N.

### 6.3 Baseline

`data/bin/osv-scanner scan source --no-resolve --format json --lockfile <lockfile> > results/raw/osv-scanner/<id>.json` (flags taken from the v2.7.1 docs `docs/scan-source.md`; step 1 confirms them with `--help` and writes any difference into PROGRESS.md), one run per lockfile, same machine day as `reachscan`'s OSV queries (record both timestamps; a drift check compares the two alert sets and the differences are reported in E2). osv-scanner alert unit = `(package, version, group)` from the JSON (`results[].packages[].groups`, to be confirmed on the first real output; if the JSON has no groups, group by alias closure myself); mine = `(name, version, group id)`; compare after expanding both through aliases. Timing: median of 3 runs, `taskset -c 5,6,7`, load average recorded next to it.

### 6.4 Metrics

Let A = alerts of osv-scanner (alias groups) on the corpus; K(cfg) = alerts kept by a configuration cfg (`reachable`, `unknown`, `not_applicable`).

- **Alert reduction** `X = 1 - |K_prod| / |A|` pooled over all repos, plus the macro average over repos with a bootstrap 95 % CI (1000 resamples over repos). Also report X split by basis (`no-path`, `package-not-imported`, `not-installed`) so that the share coming from the call graph is visible.
- **Verifiable set V** = alert groups with at least one symbol resolved in the installed version (`verified` or `name-only`, not `module-only`, not unmapped) in repos where the tests ran.
- **Positives** Z = alerts in V with at least one executed symbol under `tests` ground truth.
- **Soundness (recall)** `Y/Z`, where Y = positives that `reachscan --entries tests` keeps (`reachable` or `unknown`), with Wilson 95 % CI; and `Y_strict/Z` for `reachable` only. Also the confusion matrix static label (3 rows) by dynamic outcome (2 columns) on V.
- **False negatives** = positives labelled `unreachable`. Every one is listed in `results/false_negatives.csv` with its root cause class (unmodelled dunder, property, dynamic import, parse error, metaclass, unresolved re-export, mapping error, tracer artifact) assigned by me from the witness analysis of the call graph; the classes with counts go into "What didn't work".
- **Precision lower bound** = positives that are labelled `reachable` / all `reachable` in V. Labelled as lower bound everywhere because tests under-approximate.
- **Mapping coverage** per tier and per reason (E1).
- **Time**: wall seconds per phase per repo, median and min to max, load average at start and end.

### 6.5 Measurement plan for the placeholders of the target bullet

Target bullet: "Built a reachability-aware dependency scanner for Python projects (OSV advisories + call-graph analysis of the vulnerable functions); on [N] open-source repos it cut alerts by [X]% vs. osv-scanner while keeping [Y] of [Z] hand-verified reachable vulnerabilities; shipped as a CLI and GitHub Action."

| Placeholder | Source of the number | File | How to word it if it cannot be measured |
|---|---|---|---|
| [N] | repos with `status = evaluated` in `corpus/repos.json` (lockfile read, OSV run, both scanners run) | `results/summary.json` key `n_repos` | state the actual N; if < 30 write it as is |
| [X] | `1 - |K_prod| / |A|` pooled, with macro average and CI; computed by `eval/evaluate.py` | `results/alerts_by_repo.csv`, `results/summary.json` | if the CI is wide, give the pooled value and the range of per-repo values; if `not-installed` and `package-not-imported` make up most of the reduction, say "cut alerts by X% (of which Y points come from call-graph reachability)" |
| [Z] | positives under `tests` ground truth | `results/soundness.csv` | if Z < 20, report it exactly and drop "of Z" claims about rates |
| [Y] | positives kept by the tool with `--entries tests` | `results/soundness.csv` | report `Y_strict` too; if any false negative exists, say so with the count |
| "hand-verified" | not available: no one labels by hand | n/a | **reword**: "keeping Y of Z vulnerable functions that the projects' own test suites executed (verified automatically under a tracer)" |

Final wording template (fill only from `results/summary.json`): "Built a reachability-aware dependency scanner for Python projects (OSV advisories, fix-commit function mapping, call-graph analysis). On N open-source repos it cut osv-scanner alerts by X% (production entry points) and kept Y of Z vulnerable functions executed by the repos' own test suites, verified automatically under coverage in an offline container; shipped as a CLI (JSON, SARIF) and a GitHub Action that comments on PRs adding a reachable vulnerability." `[X]` and `[Y]` stay unfilled in the README and CV until `results/summary.json` exists.

## 7. Experiments matrix

| Id | Question | Variable | Fixed | Output file |
|---|---|---|---|---|
| E1 | mapping coverage | tier (T1, T1+T2, T1+T2+T3) | all non-MAL OSV PyPI records (dump) and the corpus alert groups | `results/mapping_coverage.csv` (rows: tier, reason, count, share) |
| E2 | inventory and baseline parity | tool (`reachscan inventory` vs osv-scanner) | corpus lockfiles | `results/parity.csv` (per lockfile: pins, vulnerable pins both, only-me, only-osv-scanner, cause) |
| E3 | alert reduction | entries = `prod` | default config | `results/alerts_by_repo.csv`, `results/summary.json` |
| E4 | soundness vs dynamic truth | entries = `tests` | default config | `results/soundness.csv`, `results/confusion.csv`, `results/false_negatives.csv` |
| E5 | call-graph backends | own, JARVIS (`--decy`), PyCG (project only, Python 3.10 venv) | same entries (tests) on a subset of at least 10 corpus repos for project-internal functions; JARVIS also for labels | `results/backends.csv` (time, nodes, edges, recall of project functions executed by tests, agreement Jaccard on reached sets) |
| E6 | ablations | weak edges {unknown (default), reachable, dropped}; hazards {default, off, strict = hazard anywhere}; symbols {loose (default), strict = only functions with deleted old lines, drop module-kind, drop broad fixes}; tiers {T1, T1+T2, all} | other factors default | `results/ablations.csv` (config, kept, X, Y, Z, Y_strict) |
| E7 | cost | cold vs warm cache; per phase | `taskset -c 5,6,7` | `results/timing.csv` (phase, repo, seconds, load average) |
| E8 | Action behaviour | fixture repo base/head | local run of the entrypoint | `tests/test_action.py` output and `results/action_demo.md` |

**Results table columns** (README table first, one row per repo and a pooled row): repo, lockfile format, pins, direct, osv-scanner alerts, mapped alerts, reachable, unknown, unreachable (of which not-installed / package-not-imported / no-path), kept %, reduction X, verifiable, dynamic positives, positives kept, scan seconds, load average.

**Key plot** `results/fig_alert_reduction.png`: horizontal stacked bars, one per repo sorted by osv-scanner alert count, each bar split into suppressed (`unreachable`, three shades by basis), `unknown`, and `reachable` (hatched where a test executed it); a second panel plots recall `Y/Z` against reduction X for each E6 configuration. The README shows the plot directly under the table.

## 8. Resource plan

- Cores 5, 6, 7 only. Every heavy command is prefixed `taskset -c 5-7`; Docker uses `--cpuset-cpus 5-7`; the scan uses at most 3 worker processes. Ground-truth containers run one at a time. Builds and tests of the tool itself use `-j3`/`-n 1`.
- RAM: each container `--memory 6g` (hard), the scanner process under 3 GB (stop and use the disk cache beyond that); total under 12 GB.
- Disk under 15 GB: `data/` budget 10 GB (uv cache 3 GB, hardlinked venvs about 3 GB net, `pkgsrc` 1.5 GB, `git` 1.5 GB, corpus checkouts 1 GB, OSV 0.2 GB). Delete venvs and work copies after use; `docker rm` and `docker image rm` only objects named `reachability-scanner-*`; the base image `python:3.12-slim` already exists and is not removed.
- Long jobs (selection, ground truth, osv-scanner runs, full evaluation) run as `setsid nohup ... > logs/<name>.log 2>&1 &` and are polled; none is left running at the end of a step unless PROGRESS.md says so.
- Network only to: api.osv.dev, osv-vulnerabilities.storage.googleapis.com, pypi.org, files.pythonhosted.org, github.com (git, release downloads), api.github.com (search only), raw.githubusercontent.com (none after selection). Ground-truth test runs have no network.
- Host load average is 40+ (measured 41, 45, 27 over 1, 5, 15 minutes): all timings are medians of repeated runs with the load next to them, and the README says so.

## 9. Repository layout

```
reachability-scanner/
  README.md SPEC.md PROGRESS.md DESIGN.md LICENSE .gitignore pyproject.toml action.yml
  src/reachscan/        __init__.py cli.py inventory.py osv.py fixes.py symbols.py sources.py
                        entrypoints.py callgraph.py label.py report.py diffmode.py
  action/entrypoint.py                      # logic of the GitHub Action, runnable locally
  .github/workflows/ci.yml                  # unit tests on push
  examples/reachscan-pr.yml                 # example workflow for users
  fixtures/sample-repo/                     # script `make_fixture.sh` builds base and head commits
  tests/                                    # unit tests, call-graph micro-benchmark, recorded OSV/git fixtures
    callgraph_cases/                        # >= 40 small cases with expected label in a header comment
    data/                                   # small recorded OSV JSON and diffs (each < 100 KB)
  eval/
    select_repos.py ground_truth.py run_osv_scanner.py evaluate.py mapping_coverage.py
    compare_backends.py make_plots.py run_all.sh
    requirements-gt.txt requirements-jarvis.txt requirements-pycg.txt
  corpus/               seed_candidates.txt candidates.json selection_log.csv repos.json
  results/              *.csv summary.json fig_alert_reduction.png ...   (all < 5 MB; raw outputs in results/raw, gitignored)
  docs/                 method.md (long form of section 5, written at the end)
  data/ logs/ private/  (gitignored)
```

`DESIGN.md` records the trade-offs: why own call graph, why weak edges give `unknown`, why test-driven ground truth, the symbol definition and its failure modes, what was considered and dropped. It is started in step 2 and finished in step 4.

## 10. Interfaces

### 10.1 JSON report (`--format json`, schema version 1)

The values below are illustrative; the field names and types are the contract.

```json
{
  "schema": 1,
  "tool": {"name": "reachscan", "version": "0.1.0"},
  "scanned_at": "2026-12-10T10:00:00Z",
  "root": ".",
  "entries": {"mode": "prod", "count": 7, "items": ["proj.cli:main"]},
  "inventory": {"lockfiles": ["uv.lock"], "packages": [{"name": "jinja2", "version": "3.1.2", "direct": true, "line": 120}], "skipped": []},
  "alerts": [{
    "id": "GHSA-cpwx-vrp4-4pq7", "aliases": ["CVE-2025-27516", "PYSEC-2026-1471"],
    "package": "jinja2", "version": "3.1.2", "severity": "HIGH", "fixed_versions": ["3.1.6"],
    "label": "reachable", "basis": "symbol-path",
    "symbols": [{"module": "jinja2.filters", "qualname": "do_attr", "kind": "function", "confidence": "verified"}],
    "mapping": {"tier": "T2", "commits": ["pallets/jinja@90457bbf33b8"], "unmapped_reason": null, "broad_fix": false},
    "witness": ["proj.app:render_page", "jinja2.environment:Template.render", "jinja2.filters:do_attr"],
    "hazards": []
  }],
  "stats": {"seconds": {"inventory": 0.1, "osv": 2.3, "fixes": 11.0, "sources": 20.4, "graph": 31.2, "label": 0.2}, "graph": {"nodes": 41000, "edges": 190000, "parse_errors": 0}}
}
```

Labels: `reachable`, `unknown`, `unreachable`, `not_applicable`. Bases: `symbol-path`, `module-imported`, `symbol-weak-path`, `hazard:<H1|H2|H3|H4>`, `unmapped-imported`, `package-not-imported`, `no-path`, `not-installed`, `malware`, `parse-error`, `source-unavailable`, `budget`. The JSON list always contains `unreachable` alerts too (suppressed in the table unless `--show-all`).

### 10.2 SARIF 2.1.0 (`--format sarif`)

One `rule` per advisory group (`id` = group id, `shortDescription` = summary, `properties.security-severity` = CVSS base score when known, else a number mapped from the severity word). One `result` per alert not `unreachable`: `level` `error` for `reachable`, `warning` for `unknown` and `not_applicable`; `locations[0].physicalLocation` = the lockfile and the package's line; `message` = package@version, fixed versions, label and basis; `codeFlows[0].threadFlows[0].locations` = the witness path (project frames carry real file and line, dependency frames carry the path relative to the unpacked source); `properties` = label, basis, tier. Validated in tests against the official SARIF 2.1.0 JSON schema using `jsonschema` (fetched once into `tests/data/`, licence noted).

### 10.3 CLI

```
reachscan scan [PATH=.] [--lockfile FILE]... [--entries prod|tests|library] [--entry module:func]...
               [--format table|json|sarif] [--output FILE] [--fail-on reachable|unknown|any|none]
               [--cache-dir DIR] [--offline] [--refresh] [--show-all] [--jobs N]
reachscan inventory [PATH] [--json]
reachscan explain ALERT_ID [PATH]        # prints symbols, mapping tier, witness path or the reason for the label
reachscan diff --base SCAN_OR_REF --head SCAN_OR_PATH [--include-unknown] [--format markdown|json]
```

Exit codes: 0 nothing to fail on; 1 alerts at or above `--fail-on`; 2 usage or parse error; 3 offline cache miss.

## 11. Milestones and acceptance checks

| M | Content | Acceptance (all measurable and run by a command written in PROGRESS.md) |
|---|---|---|
| M1 | Inventory, three formats, transitive, markers, lines | unit tests with at least 3 fixtures per format incl. extras, markers, hashes, `-r` includes, a skipped VCS requirement; on every corpus lockfile `reachscan inventory` exits 0; set of vulnerable `(name, version)` equals osv-scanner's on at least 98 % of lockfiles, each difference explained in `results/parity.csv` |
| M2 | OSV client, cache, alias grouping, fix finder, symbols, sources | second identical run issues 0 HTTP requests (test); alias grouping test: every raw id in exactly one group; zip-slip test rejects `../x` and symlink members; gold set of at least 20 advisories (assembled by reading their fix diffs, stored in `tests/data/gold_symbols.json`, including the jinja `do_attr` example) reproduces its symbols exactly for at least 90 %; `results/mapping_coverage.csv` exists with every unmapped advisory carrying a reason |
| M3 | Call graph, entries, labels, JSON | the micro-benchmark `tests/callgraph_cases/` (at least 40 cases: direct, alias, `from`-import, relative import, star import, re-export, method via `self`, inherited method, instance from constructor, annotation-typed receiver, decorator, callback argument, `super()`, class instantiation, dynamic import, `getattr` with variable, name-only dispatch, megamorphic, `TYPE_CHECKING` import, unreachable twin of each) passes 100 %; cross-package test with two fake distributions; `fixtures/sample-repo` pinned to `jinja2==3.1.2`: the function that calls `|attr` gets `reachable` for the `do_attr` advisory, the project that never touches Jinja gets `unreachable` with basis `package-not-imported`; scan of three corpus repos completes inside the time budget |
| M4 | Corpus, baseline, ground truth, experiments E1 to E7 | `corpus/repos.json` committed before any result file; each repo has a `status`; ground truth completed for at least 25 repos (target 30); `results/summary.json` holds `n_repos`, X with CI, Z, Y, Y_strict; every false negative classified; E5 ran for at least 10 repos or says why not |
| M5 | SARIF, diff, CLI polish, Action, sample repo | SARIF validates against the official schema; `tests/test_action.py` runs `action/entrypoint.py` with a faked event on the fixture repo (base without reachable alert, head adding a vulnerable pin and a call) and asserts the comment mentions the advisory id and a witness path and the exit code is 1; with `REACHSCAN_DRY_RUN=1` no network call to GitHub is made; `.github/workflows/ci.yml` runs the unit tests |
| M6 | README, DESIGN.md, docs | README starts with the results table then the key plot, contains the Mermaid architecture, method, "What didn't work" with numbers, reproduce commands without absolute host paths, limits; every number in it appears in a file under `results/` and the command that produced it is named; placeholders [X] and [Y] filled only from `results/summary.json` |

## 12. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| 41 % of advisories have no fix commit reference (measured, 8,527 of 14,453) | many alerts stay `unmapped`; function-level reduction smaller | tier T3, `unmapped-imported` -> `unknown`, `package-not-imported` still removes alerts; report coverage per tier |
| Few corpus alerts execute under tests (Z small) | wide CI, weak claim | extend to 60 repos (6.2.6); if Z stays below 20, report counts only |
| Test suites need services or network | fewer repos qualify | filter in 6.2.3 is mechanical; pool is large (searches plus seeds) |
| Sdist-only or Python-version-incompatible pins | install fails | wheels only, 90 % rule, per-package fallback, `install_failed` recorded |
| Fix commits that refactor many functions (broad fixes) | inflated symbol set, false `reachable` | `broad_fix` flag, ablation E6, precision reported as lower bound |
| Hazard rule makes `unknown` too common | reduction collapses | rule is region-limited (5.8); E6 reports `hazards=off/strict`; if unknown share exceeds 50 %, DESIGN.md explains which hazard dominates |
| Call graph misses edges (dunders, properties) | false negatives vs dynamic truth | each false negative classified; modelling the biggest class is allowed in step 3 only before the final run and is recorded |
| Coverage tracer slows tests | timeouts | `COVERAGE_CORE` choice measured, 25 min cap, `--timeout=120` |
| GitHub search quota shared with other users of this IP | candidate list truncated | seed list, cache, 7 s spacing, at most 30 requests |
| OSV data changes between baseline and my run | parity noise | same day, both timestamps recorded, parity experiment E2 |
| Root disk 97 % full, host load 40+ | disk errors, noisy timings | data under `data/` with budgets, deletions after use, load recorded |
| PyCG 0.0.8 broken on 3.11+, JARVIS rc quality | E5 incomplete | separate venvs, versions pinned, failures reported as results |
| Running untrusted tests | host compromise | container, no network, no capabilities, non-root user, pids and memory limits, nothing from the repo executed on the host |

## 13. Security and honesty constraints that bind the implementation

- Defensive only. The tool never runs, imports or installs analysed code; the only code executed from third parties is the test suites, inside the offline container.
- No contact with anyone: no issues, comments, advisories or emails. Scanning of other hosts is not done; network traffic is limited to the endpoints in section 8.
- No exploit or proof-of-concept code is written. Fixtures use benign calls only (for example `Template("{{ x|attr('y') }}")` on harmless input, never a payload).
- If any scan of a repository reveals a previously unknown bug in a project (not expected), details stay under `private/` (gitignored) and the public files report counts only.
- Every number in the README comes from a committed file in `results/` and the command that wrote it.

## 14. References

- Ponta, Plate, Sabetta. "Beyond Metadata: Code-centric and Usage-based Analysis of Known Vulnerabilities in Open-source Software." ICSME 2018. arXiv:1806.05893 (Eclipse Steady / Vulas: vulnerable methods taken from the fix commit, static and dynamic reachability).
- Ponta, Plate, Sabetta. "Detection, assessment and mitigation of vulnerabilities in open source dependencies." Empirical Software Engineering, 2020.
- Pashchenko, Plate, Ponta, Sabetta, Massacci. "Vulnerable Open Source Dependencies: Counting Those That Matter." ESEM 2018. arXiv:1808.09753 (about 20 % of vulnerable dependencies were not deployed).
- Salis, Sotiropoulos, Louridas, Spinellis, Mitropoulos. "PyCG: Practical Call Graph Generation in Python." ICSE 2021. arXiv:2103.00587 (precision about 99.2 %, recall about 69.9 % on their benchmarks; 0.38 s per 1k LoC).
- Yan et al. "Scalable and Precise Application-Centered Call Graph Construction for Python" (JARVIS). arXiv:2305.05949.
- OSV schema: https://ossf.github.io/osv-schema/ and API: https://google.github.io/osv.dev/api/
- OASIS SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/
- PEP 440 (versions), PEP 503 (name normalisation), PEP 508 (markers).
- osv-scanner v2.7.1 supported lockfiles (`uv.lock`, `poetry.lock`, `requirements.txt`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`): `docs/supported_languages_and_lockfiles.md` in the release tag.
- coverage.py docs: `[run] patch = subprocess`, `COVERAGE_CORE`.

## 15. Build steps

The steps run in order; each ends with a commit per milestone (`feat:`, `test:`, `docs:` Conventional Commits, no trailers) and an update of PROGRESS.md.

### Step 1: foundations (M1 and M2)

Goal: from a lockfile to a list of alerts with vulnerable symbols, without any call graph yet.
Do: create `.venv` with `uv venv --python 3.13` and `pip install -e '.[dev,eval]'`; implement `inventory.py`, `osv.py`, `sources.py`, `fixes.py`, `symbols.py`, the `inventory` and a minimal `scan --format json` command that prints alerts with symbols and label `unknown`/basis `not-yet-analysed`; write `tests/data/` recordings; write `eval/mapping_coverage.py` (E1) and run it on the dump; download and verify osv-scanner into `data/bin/`; start DESIGN.md.
Acceptance checks: all M1 and M2 checks above except the corpus-wide parity (the corpus does not exist yet; run parity on the five fixture lockfiles instead); `pytest -q` green; `results/mapping_coverage.csv` committed with the dump-wide numbers; gold set of at least 20 advisories at 90 % or better; HTTP-request counter test passes.

### Step 2: reachability (M3)

Goal: labels with witness paths.
Do: `entrypoints.py`, `callgraph.py`, `label.py`, JSON report with labels, `explain`, the `tests/callgraph_cases/` micro-benchmark, `fixtures/sample-repo`, the three scans on real repos for timing, and DESIGN.md sections on the call graph and the hazard rule. Build `.venv-jarvis` and `.venv-pycg` and a small adapter to run each on a test project (needed by step 3).
Acceptance checks: all M3 checks; scan of the sample repo and three real repos inside the budget; `pytest -q` green; DESIGN.md has the edge table and the list of unmodelled constructs.

### Step 3: evaluation (M4)

Goal: the numbers.
Do: `eval/select_repos.py` and freeze `corpus/repos.json`; `eval/run_osv_scanner.py`; `eval/ground_truth.py` (install and offline test runs, all in background with `setsid nohup`, one repo at a time inside cores 5-7); `eval/evaluate.py` (E2, E3, E4, E6, E7); `eval/compare_backends.py` (E5); `eval/make_plots.py`; classify every false negative; make at most one round of call-graph fixes after the first false-negative review, rerun, and record both rounds in `results/` and DESIGN.md; write `results/summary.json`.
Acceptance checks: all M4 checks; `results/*.csv`, `summary.json` and `fig_alert_reduction.png` exist; corpus frozen before results (git log order shows it); no container or venv left over (`docker ps -a --filter name=reachability-scanner` empty; `data/venvs` removed or documented); disk under budget.

### Step 4: product and README (M5 and M6)

Goal: shippable CLI, Action, documentation.
Do: SARIF, `diff`, Markdown comment, `action.yml`, `action/entrypoint.py`, `.github/workflows/ci.yml`, `examples/reachscan-pr.yml`, `tests/test_action.py`, E8; finish DESIGN.md and `docs/method.md`; write README (results table first, key plot, Mermaid architecture, method, "What didn't work" with numbers including the PyCG finding, the 41 % unmapped finding and the false-negative classes, reproduce steps, limits); fill `[X]`/`[Y]` wording from `results/summary.json`; final cleanup (`docker compose`/`docker rm` of anything named `reachability-scanner-*`, delete venvs, keep nothing running).
Acceptance checks: all M5 and M6 checks; a fresh clone followed by the README's reproduce commands runs `pytest -q` green and `reachscan scan fixtures/sample-repo --format sarif` produces valid SARIF; `git status` clean; no file larger than 5 MB in git.
