# How reachscan works

This is the long form of the method. `DESIGN.md` has the reasons for each choice and where it is weak; `SPEC.md` is the contract I built against. Module names are in `src/reachscan/`.

The pipeline for one project:

```
lockfile -> pins -> OSV advisories -> fix commits -> vulnerable functions
                                                          |
project entry points -> call graph through project + installed pins -> label per advisory -> table / JSON / SARIF / PR comment
```

## 1. Inventory (`inventory.py`)

Input: `requirements.txt`, `poetry.lock`, `uv.lock` (found automatically at the project root, or given with `--lockfile`). Output: a list of exact pins `name==version` with PEP 503 normalised names, the lockfile and line of each, its environment marker, and whether it is a direct or a transitive dependency.

- Only exact pins are inventoried. `==` and `===` in requirements files; lockfiles already hold exact versions. A line I cannot pin (`>=`, VCS, URL, local path) is listed under `skipped`, never dropped silently.
- `-r` includes are followed. `-c` constraint files pin a package only when some requirement asks for it (pip's rule).
- `uv.lock` forks (one package locked in several versions for different Python ranges) keep their `resolution-markers` as the pin's markers.
- `poetry.lock` does not say what is direct; I read the sibling `pyproject.toml`. A flat `requirements.txt` cannot say either, so `direct` is `null` there.

## 2. Advisories (`osv.py`)

`POST /v1/querybatch` in chunks of 500 pins (with pagination), then `GET /v1/vulns/{id}` for each distinct id, in parallel, with retries on 429 and 5xx. The server does the version-range matching, as osv-scanner does, so both tools are asked the same question. Every answer is cached on disk (`<cache>/osv/`), so a second identical run makes no HTTP request (a test counts them) and `--offline` runs entirely from the cache; a first run without network exits with code 3.

Alerts are grouped by alias: a GHSA, a PYSEC and a CVE for the same bug are one alert (union-find over `id` and `aliases`). `MAL-` records are labelled `not_applicable` (malware has no vulnerable function) and never fetched further.

## 3. Fix commits (`fixes.py`)

For each alert group I look for the commit that fixed it, in three tiers, and record which one worked:

- **T1** `GIT` ranges in the OSV record (`fixed` events with a commit).
- **T2** commit URLs in the record's `references`. A link to a repository that is neither named like the package nor named by the record's own package or git reference is skipped (`ambiguous`), because advisories link to many unrelated commits.
- **T3** pull-request URLs, resolved by searching the default branch for `(#N)` or `Merge pull request #N`.

Everything is plain `git` (`git fetch --depth 2 origin <sha>` into a throw-away repository, with the user's git config, credential helpers and hooks switched off), so the 60-requests-per-hour limit of the GitHub API never applies and no token is used. Only the diff and the old-side files are cached. If no commit is found, or the commit changes no Python file, or only tests and docs, the alert stays unmapped with the reason written in the report (`no_ref`, `no_py_changes`, `only_tests_or_docs`, `ambiguous`, `non_github`, `pr_not_found`, `fetch_failed`).

## 4. Vulnerable symbols (`symbols.py`)

A vulnerable symbol is the outermost function or method of the old (pre-fix) file that contains a non-trivial changed line of the fix. I parse the old-side file with `ast` and map the changed old-line ranges to qualified names (`jinja2.filters:do_attr`, `pkg.mod:Class.method`). Nested functions fold into their parent. Comment-only, blank-line, docstring-only and `__version__` changes are trivial. A changed line outside every function (a class body, a module-level table) gives the symbol `<module>` with confidence `module-only`. A pure insertion belongs to a function only inside it, or when it is indented deeper than the `def` it follows.

The fix is usually newer than the installed version, so each symbol is looked up in the installed file: absent means dropped (`symbol_missing`); present is `verified` if at least half of the deleted old lines still occur in it, else `name-only`. Fixes touching more than 15 functions are flagged `broad_fix`.

## 5. Package sources (`sources.py`)

For every pin whose marker is true for CPython 3.12 on Linux, I download the wheel (or sdist) from PyPI and unpack only `*.py`, `*.pyi` and the metadata files. Absolute names, `..` components and link members are rejected, and member and total sizes are capped, so an archive cannot write outside its folder. Nothing is installed or imported: the scanner needs no virtualenv and runs the same in the CLI and in the Action.

## 6. Entry points (`entrypoints.py`)

`--entries prod` (default): console scripts from `[project.scripts]`, `[tool.poetry.scripts]`, `setup.cfg`, a literal `entry_points=` in `setup.py`; every `__main__.py` and `if __name__ == "__main__":` block; Django `manage.py`, `wsgi.py`, `asgi.py`, `urls.py`; functions with route-like decorators. `--entries tests` takes test functions, test classes, fixtures and `conftest.py` hooks (what the ground truth executes); `--entries library` takes every public function of the project's own packages and is also the fallback when nothing is found (the report says which mode ran); `--entry module:func` adds one by hand. The project is only read, never imported.

## 7. Call graph (`callgraph.py`)

A whole-program, function-level graph over the project and the installed sources of the pins, built lazily from the entry points: a node is expanded only when the search reaches it. Nodes are `(module, qualname)`, plus `<module>` (the body that runs on import) and `<main>` (the `__main__` block, kept apart so that importing a module does not "run" it).

Edges have two strengths. **Firm** edges come from names and types I resolved: direct calls, imports and re-exports, `self.m()`, `super().m()`, class-hierarchy overrides, receivers typed by a constructor or an annotation, properties, `with`, decorators, and functions referenced without a call (passed as an argument, stored in a table). **Weak** edges are guesses by method name (an unknown receiver and 1 to 20 methods with that name), protocol methods and `getattr(obj, "prefix" + x)`. The firm graph is searched first; the weak graph only if there is no firm path. DESIGN.md section 8 has the full edge table and the list of constructs that are not modelled.

## 8. Labels (`label.py`)

For each alert, first match wins:

1. marker false for the target environment: `unreachable` (`not-installed`)
2. malware: `not_applicable`
3. source unavailable, edge or time budget exceeded, parse error in a reached package: `unknown` (with that basis)
4. no vulnerable symbol (mapping failed): `unreachable` (`package-not-imported`) if no reached module imports the package and no hazard could bridge the gap, else `unknown` (`unmapped-imported`, or `hazard:<kind>`)
5. a vulnerable function on a firm path from an entry point: `reachable` (`symbol-path`), with the path as the witness; a module-level symbol whose module is imported: `reachable` (`module-imported`)
6. a vulnerable function on a weak path only: `unknown` (`symbol-weak-path`)
7. a relevant hazard: `unknown` (`hazard:H1` to `H4`)
8. otherwise `unreachable` (`no-path`)

A hazard is a construct that can load or call code by a string computed at run time (H1 dynamic import and plugin lookup, H2 `eval`/`exec`/`getattr` with an unknown name, H3 a call to an unresolved method with the vulnerable method's name, H4 parse errors). "No path" only proves the vulnerable function is not called if no hazard could bridge the gap, so a relevant hazard turns `unreachable` into `unknown`. `unknown` is never hidden: it is in every output and `--fail-on unknown` fails on it.

## 9. Output (`report.py`, `diffmode.py`, `cli.py`)

- `reachscan scan` prints a table, JSON (schema 1: inventory, alerts with symbols, mapping tier and reason, label and basis, witness path and its file and line locations, hazards, per-phase seconds) or SARIF 2.1.0.
- `reachscan explain ALERT_ID` shows the symbols, the fix commit tier, the witness path or the reason for the label.
- `reachscan diff --base REF_OR_JSON --head PATH_OR_JSON` lists the alerts that the head adds with a counted label (`reachable`, and `unknown` with `--include-unknown`) and renders them as a Markdown comment with at most 10 witness frames.
- The GitHub Action (`action.yml`, `action/entrypoint.py`) scans the pull request's base commit in a temporary git worktree and the head, writes the SARIF of the head, posts the comment with `gh pr comment` when something new is reachable, and exits 1 according to `fail-on`.

Exit codes: 0 nothing at or above `--fail-on`; 1 alerts at or above it; 2 usage or parse error; 3 offline cache miss.

## 10. How I measured it (`eval/`)

- **Corpus.** 30 repositories chosen by a rule written before any result (`corpus/`): GitHub search plus seeds, lockfile of a supported format, at least 2 alert groups, at least 20 tests, at least 90 % of the pins installable as wheels, at least 20 tests passing offline.
- **Baseline.** osv-scanner v2.7.1 on the same lockfile (`eval/run_osv_scanner.py`).
- **Ground truth.** For each repository the locked wheels are installed into a venv in a container (`eval/ground_truth.py`); the repository's own tests run in a second container with no network, no capabilities and memory and process limits, under `coverage`. A vulnerable function that a test executed is a positive. A positive that the tool calls `unreachable` is certainly an error of the tool; a negative proves nothing, because tests do not run everything, so precision is only ever a lower bound.
- **Metrics** (`eval/evaluate.py`): alert reduction X = 1 - kept/osv-scanner alerts, split by label basis; the set V of alerts with a function symbol in a repository whose tests ran; Z = positives in V; Y = positives that `--entries tests` keeps (`reachable` or `unknown`); Y_strict = positives labelled `reachable`; false negatives = positives labelled `unreachable`.
