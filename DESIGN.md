# Design notes and trade-offs

This file records why `reachscan` is built the way it is, what I considered and dropped, and where the design is known to be weak.
It covers the foundations (inventory, advisories, fix commits, vulnerable symbols), the reachability part (entry points, call graph, labels, hazards), the corpus evaluation (sections 12 to 15) and the product (SARIF, pull-request mode, the Action: section 16). Section 17 lists what I would change first. SPEC.md has the full contract; `docs/method.md` describes how each stage works; this file has the reasons and the failure modes.

## 1. Inventory

**Decision.** Only exact pins are inventoried. `requirements.txt` accepts `==` and `===`, nothing else. `poetry.lock` and `uv.lock` already contain exact versions. Everything else (VCS, URL, local path, `>=`) is listed in `inventory.skipped` and printed, never dropped silently.

**Why.** An advisory match needs a version. Guessing one from `>=1.26` produces alerts for a version the user may not run.

**Where I differ from osv-scanner (measured on the fixture lockfiles, `results/parity_fixtures.csv`).**
- osv-scanner turns `urllib3>=1.26` into a pin of `1.26` and lists `numpy` with an empty version; it then reports the alerts of `urllib3==1.26`. I skip such lines. On a real corpus this makes osv-scanner's alert count higher for projects with loose requirements files, and the README says so when it compares counts.
- osv-scanner ignores `-c constraints.txt`. pip uses a constraint to pin a package that some requirement asks for. I do the same: `requests>=2.0` plus `requests==2.31.0` in a constraint file is pin `2.31.0`; a constraint for a package nobody requires is not installed and becomes a note.
- osv-scanner lists git and local workspace packages as pins. I skip them (no PyPI release to look up).

**uv forks.** A package locked in several versions (one per Python range) carries `resolution-markers`; I keep them as the pin's markers. Without that, every fork looks installed on every platform. Markers are stored as text and not evaluated for alert counting (osv-scanner does not evaluate them either); they are evaluated only for the ground-truth install.

**Direct versus transitive.** `poetry.lock` has no flag for it; I read the sibling `pyproject.toml` (PEP 621, `[tool.poetry]`, group tables). `requirements.txt` cannot say, so `direct` is `null` there.

## 2. Advisories

**Decision.** The OSV HTTP API (`querybatch`, then `/v1/vulns/{id}`), cached on disk; the version-range matching is done by the server, never by my code.

**Why.** osv-scanner asks the same service, so the alert sets are comparable by construction (E2: all alert groups agree on the fixture lockfiles whenever the pins agree). The PyPI dump is used only for the ecosystem-wide statistic (E1).

**Alias grouping.** Union-find over `id` and `aliases`. One GHSA, one PYSEC and one CVE for the same bug are one alert. The group id is the first GHSA, else PYSEC, else CVE, else the smallest id. The test checks that the raw ids are partitioned: every raw id lands in exactly one group.

**Offline fallback not built.** SPEC 4.1 mentions matching against the dump when the API is unreachable on a first run. I did not build it: a first run without network now exits with code 3. The cache covers every later run. Reason: it is a second matcher that I would have to keep equal to the server's PEP 440 logic.

## 3. Fix commits

**Decision.** Three tiers, tried in order, the tier that worked is recorded: T1 `GIT` ranges in the OSV record, T2 commit URLs in `references`, T3 pull-request URLs resolved by searching the default branch history for `(#N)` / `Merge pull request #N`.

**Plain git, no GitHub API.** The unauthenticated API allows 60 requests per hour. `git fetch --depth 2 origin <sha>` costs about a second and 0.4 MB per commit. git runs with `GIT_CONFIG_GLOBAL=/dev/null`, `credential.helper=` and `core.hooksPath=/dev/null`, so nobody's token or hook can be used (a test asserts the flags). Nothing from a fetched repository is executed.

**History for T3 and for abbreviated SHAs is treeless.** My first version fetched blobless history (`--filter=blob:none`); on tensorflow that alone was 2.6 GB on a disk that is 97 % full. Commits-only history (`--filter=tree:0`) is 13 MB for mlflow (590 MB blobless) and takes 2 s. Each fix commit is fetched with `--depth 2` into a throw-away repository that is deleted after the diff and the old-side files are read; only that result is cached. Keeping the fetched commits cost 1 GB for tensorflow alone in my first sample run, so I stopped keeping them. A hard budget on `data/git` (`budget_mb`, default 3000) remains as a guard.

**WEB references need a reason to be trusted.** A `WEB` link to a commit in a repository that is neither named like the package nor named by the record's own `PACKAGE`/`GIT` reference is skipped (`ambiguous`); advisories link to many unrelated commits.

**Known ceilings.** (a) About 30 % of advisory groups carry no commit or PR reference at all (E1); these stay `unmapped`. (b) A T3 search finds nothing when the PR was merged on a release branch or squashed with another title (`pr_not_found`). (c) A fix that touches only C code or non-Python files gives `no_py_changes`. All three are counted by reason in `results/mapping_coverage.csv`; none is hidden.

## 4. Vulnerable symbols

**Definition.** The outermost function or method of the old-side file that contains a non-trivial changed line of the fix commit (Eclipse Steady's code-centric method). Nested functions fold into their parent: a closure cannot be called by name from outside.

**Why the old side.** Line numbers of deleted lines are only valid in the pre-fix file, and the vulnerable code is the pre-fix code.

**Rules I added after reading real diffs (each one has a test and a gold-set case).**
1. *Insertions.* A pure insertion has no old line to own it. Git reports it after line `a`. It belongs to the function containing `a`, or, when `a` is the last line of a function (or the blank lines after it), only if the first added line is indented deeper than that function's `def`. Otherwise the insertion is a new definition and maps to nothing. Without the indentation rule, every new method added after an existing one would blame the existing method. Without the "trailing blank lines" rule, a line added at the end of `UploadFile.__init__` was lost (the first gold run exposed it).
2. *Docstrings.* A hunk that only edits docstring text is dropped. The added lines of such a hunk cannot be parsed on their own, so the decision looks at the old side (all changed old lines are trivial and at least one is inside a docstring). An insertion between docstring lines is dropped too.
3. *Class bodies and module level.* A changed line outside every `def` gives the symbol `<module>` with confidence `module-only` (a regex edited in a lexer table, a field of a dataclass). "The module was imported" is weak evidence of exposure, so they carry their own confidence. In the labelling step a reached module still makes the alert `reachable` with basis `module-imported` (a changed class-body or module-level line does run on import), and the report says so; section 9 shows how the basis is kept apart in the numbers.
4. *Version bumps.* A changed `__version__ = ...` line is treated like a comment. Fix commits of certifi, idna and urllib3 bump the version, and the first scan of the fixture lockfiles showed `certifi:<module>`, `idna.package_data:<module>` and `urllib3._version:<module>` as vulnerable symbols; they now report `no_function` instead.
5. *Import-only hunks* are kept and flagged (`import_only`): a changed import can matter, but it is weaker than a changed body.

**Installed-version check.** The fix commit is usually newer than the installed version. The symbol is looked up in the installed file: missing means dropped (`symbol_missing`); present means `verified` if at least half of the deleted old lines still occur in it, else `name-only`. Insertion-only symbols can only be `name-only`.

**Failure modes I know of.**
- *Renames between installed version and fix.* setuptools 78.1.0 is affected, but `PackageIndex._resolve_download_filename`, the function the fix edits, does not exist in 78.1.0; the same code is inline in `_download_url`. The extractor reports `symbol_missing` and no symbol. The advisory is then unmapped instead of wrong. This is the gold-set case GHSA-5rjg-fvgr-3xxf.
- *Refactoring commits* inflate the symbol set (`broad_fix` above 15 functions); ablation E6 will drop them.
- *Fix in a different file than the vulnerable one* (a sanitiser added in a caller) is invisible to a diff-based method.
- *sdist-only dependencies.* An sdist has no installed layout; I guess the roots (`src/`, `lib/`, else the top directory) and the manifest says `layout: sdist-guess`. markdown2 showed it: its module is `markdown2` but lives in `lib/`. A `package_dir` mapping I cannot see without running `setup.py` will still defeat the guess.
- *Files that do not parse* (Python 2 code in old versions) fall back to a `<module>` symbol so the advisory is kept rather than lost.

## 5. Package sources

Wheels and sdists are unpacked with a whitelist (`*.py`, `*.pyi`, `METADATA`, `RECORD`, `entry_points.txt`, `top_level.txt`, `PKG-INFO`) and are never installed or imported. Absolute names, `..` components and link members are rejected; the member and total sizes are capped. Preference: pure wheel, then CPython 3.12 manylinux wheel, then any wheel, then sdist. This keeps the scan identical in the CLI and in the Action, and it means the scanner needs no virtualenv.

## 6. What I considered and dropped

- **osv-scanner as the engine.** It does call analysis only for Go and Rust; its Python output is a version match. It is the baseline, not a component.
- **The GitHub REST API for commits.** Rate limit; plain git does the same job.
- **Trusting `affected[].ecosystem_specific` for functions.** It is present in 2 of 14,453 records (SPEC 4.2); there is nothing to read.
- **A hand-labelled gold set.** Not available. The 28-advisory gold set here is a regression test of the extractor written from the diffs, by the same person who wrote the extractor; it is not an accuracy estimate. Its first run matched 25 of 28; two mismatches were extractor bugs (the trailing-blank-line insertion and the `lib/` layout of an sdist), one was a mistake in my expectation (I had not looked at the installed file). All three are described in PROGRESS.md.

## 7. Entry points

`prod` is the default because the question a user asks is "does my application run this code". Entries are found by reading the project, never by importing it: console scripts from `[project.scripts]`, `[tool.poetry.scripts]`, `setup.cfg` and a literal `entry_points=` in `setup.py`; every `__main__.py`; every `if __name__ == "__main__":` block; Django `manage.py`, `wsgi.py`, `asgi.py`, `urls.py`; functions decorated with route-like names (`route`, `get`, `post`, `command`, `task`, ...). If nothing is found the mode falls back to `library` (every public function and method of the project's own packages) and the report says `entries.mode = "library"`, because that over-approximates what callers use.

**Why `<main>` is its own node.** The block under `if __name__ == "__main__":` runs only when the file is the script, not when it is imported. If it were part of the module node, `import app` would "execute" it and an alert reachable only from that block would be a false positive. The micro-benchmark has the twin case (`21b_main_block_not_run_on_import`); JARVIS and PyCG fail it (section 9) because they treat the module body as one unit.

**Why every entry also gets its module node.** Running `pkg.cli:main` imports `pkg.cli` and therefore `pkg/__init__.py` first (case `41c_entry_module_parent_package_runs`). Forgetting that hides module-level code of the project and of every parent package.

## 8. Call graph (callgraph.py)

**Shape.** Whole program, function level, built lazily: a node is expanded (its body read) only when the worklist reaches it, so the graph of a dependency that is never reached costs nothing beyond parsing. Nodes are `(module, qualname)`; nested defs fold into the outermost def (a closure cannot be named from outside); `<module>` is the body that runs on import, `<main>` the script block. Parsing covers the import closure from the entries, over every `import` including those inside functions and `try/except`, both sides of `sys.version_info` and `sys.platform` tests, minus `if TYPE_CHECKING:` bodies. It over-approximates what is imported; the walk from the entries decides what is reached.

**Two strengths, searched in two passes.** `firm` edges come from names and types I resolved; `weak` edges are guesses by method name. The firm graph is searched first; only when it gives no path is the weak graph searched. `reachable` needs a firm path (shortest, kept as the witness). A weak-only path gives `unknown`, with the weak path as the witness. This keeps `reachable` something I can defend line by line and puts every guess on the `unknown` side.

**Edge table (what produces an edge; each row has at least one micro-benchmark case).**

| Construct in the body of a node | Edge | Strength |
|---|---|---|
| `f(...)` where `f` resolves through scopes, imports, aliases to one function | node -> function | firm |
| `mod.f(...)`, `pkg.sub.f(...)` via import bindings, re-exports through `__init__`, `from m import *` (honours `__all__`) | node -> function | firm |
| `Cls(...)`; also naming a class as a value (callback, dict entry) | `__init__`, `__new__`, `__post_init__` along the MRO (DFS over resolved bases) | firm |
| every instantiated or referenced class | its protocol methods (`__enter__`, `__iter__`, `__getitem__`, `__call__`, ...) and `property` getters | weak |
| `self.m()`, `cls.m()`, `super().m()` | `m` along the MRO, plus overrides in known subclasses (class-hierarchy analysis) | firm |
| `x.m()` with `x` typed by a constructor call in the same function, a parameter/variable/return annotation (also string and `Optional[...]`), `with Cls() as x`, or `self.attr = Cls()` | `m` on that class, as above | firm |
| attribute access that hits a `property` | the getter | firm |
| `with Cls(...)` | `__enter__`, `__exit__` | firm |
| a function or method referenced without a call (argument, dict/list value, assignment, return, `Thread(target=f)`, `partial(f)`, `executor.submit(f)`) | node -> function ("address taken") | firm |
| `@deco` on a def | node -> the decorator call; and a reference edge to the decorated function unless the decorator is a known benign one (`property`, `staticmethod`, `lru_cache`, ...) | firm |
| `import x`, `from x import y` | `module:x` and every parent package, and `module:x.y` when `y` is a submodule | firm |
| `x.m()` with unknown receiver, 1 to 20 methods named `m` in the parse set | edges to all of them | weak |
| the same with more than 20 candidates | no edge; the name goes to the node's `megamorphic` set (hazard H3) | none |
| `getattr(obj, "visit_" + k)` with `obj` of a known class | methods of that class (own, inherited, overriding) whose name starts with the known prefix | weak |
| a module-level or class-body statement | executed as part of `<module>` exactly like a function body | firm |

**Unmodelled constructs (each can hide an edge; the README "Limits" repeats this list).**
- Operators and protocols are not resolved to the implementing method. The weak protocol edge above stops them from being called `unreachable`; the price is more `unknown` instead of `reachable`.
- Descriptors other than `property`, metaclasses, `functools.singledispatch`, `__getattr__` forwarding, `__init_subclass__` side effects, `exec`-defined code and monkey-patching of other modules.
- Instance attributes assigned outside `__init__`, containers of instances (`for h in handlers: h.run()` falls back to the weak name-based edge), return values through more than one hop of unannotated calls.
- C extensions and the standard library are leaves. A callback handed to them is covered only by the "address taken" edge.
- Conditional definitions are all kept, so a Windows-only subclass is "reachable" from code that dispatches on `self._acquire()` through class-hierarchy analysis (see section 9, filelock).

**Budgets.** Stop with label `unknown`, basis `budget`, above 2,000,000 edges or 600 s. Parse errors in a reached distribution give `unknown`, basis `parse-error`; a distribution whose source could not be unpacked gives `unknown`, basis `source-unavailable`. Neither case is hidden.

## 9. Labels and the hazard rule

**Order of the decision** (first match wins; `label.py`): marker false for CPython 3.12 on Linux -> `unreachable` (`not-installed`); malware -> `not_applicable`; source unavailable, budget, parse error -> `unknown`; no symbol -> reachable package with no mapping is `unknown` (`unmapped-imported`), unreached package is `unreachable` (`package-not-imported`); a symbol on a firm path -> `reachable` (`symbol-path`); a module-level symbol whose module is reached -> `reachable` (`module-imported`); a symbol on a weak path -> `unknown` (`symbol-weak-path`); a relevant hazard -> `unknown` (`hazard:<kind>`); otherwise `unreachable` (`no-path`). `unknown` is kept in the report and in exit codes (`--fail-on unknown`).

**Why hazards exist.** The graph cannot see code chosen by a string at run time. A "no path" result is only a proof of absence if no such mechanism could bridge the gap. Hazards are evaluated only on nodes reached by firm edges, in three places: the project code, the vulnerable distribution, and the distributions that depend on it directly. A hazard anywhere else (a dev tool in the lock) cannot reach the vulnerable function through an edge I could not see.

| Hazard | Trigger | Applies to an alert when |
|---|---|---|
| H1 dynamic import | `importlib.import_module`, `__import__`, `pkgutil.iter_modules/walk_packages`, `importlib.metadata.entry_points`, `pkg_resources.iter_entry_points` | the argument is unknown; or a known constant names a module of the vulnerable distribution; or a known prefix could start one; or the entry-point group is one the distribution registers (read from its `entry_points.txt`) |
| H2 dynamic attribute or code | `getattr` with a non-constant name on a receiver of unknown type, `globals()[x]`, `vars(x)[y]`, `eval`, `exec`, `compile`, `type()` with computed bases | in the region (above); a pure lookup counts only if some module of the distribution is already imported, because a lookup cannot load code |
| H3 megamorphic dispatch | a call `x.m()` with unknown receiver and more than 20 methods named `m` | `m` is the simple name of a vulnerable method |
| H4 | parse error or no source in the vulnerable distribution | always |

What this rule costs, measured (`results/ablation_step2.csv`, `python eval/ablate_real.py`; a cold fill, then offline runs of the same project with the hazard rule switched):

| project | alerts | default | hazards off | note |
|---|---|---|---|---|
| beets | 30 (all filelock 4.2.6) | 0 reachable, 30 unknown, 0 unreachable | 0 reachable, 0 unknown, 30 unreachable | one `compile`/`eval` in the project's template engine (`beets.util.functemplate`) makes every alert unknown |
| poetry | 30 (all filelock 4.2.9) | 15 reachable, 15 unknown, 0 unreachable | 15 reachable, 2 unknown, 13 unreachable | `getattr(self._current, name)` in filelock itself (`_delegate_to_current`) and two lookups in poetry's console code |
| textual | 162 (13 packages) | 31 reachable, 131 unknown, 0 unreachable | 31 reachable, 18 unknown, 113 unreachable | `importlib.import_module(<name from an environment variable>)` in `App.get_driver_class` |

Both rows are the same trade-off seen from two sides. With the rule, a project that calls `eval` anywhere cannot get an `unreachable` label for any package that has no import path to it, and that is safe but costs alert reduction. Without it, `unreachable` would claim something the analysis cannot know. I keep the rule for the first evaluation round (SPEC E6 measures `--hazards off` against the dynamic ground truth) and decide after the false-negative review whether `eval`/`exec` in project code should apply only to packages that are already imported. I did not change it now: tuning the rule on three projects before any ground truth exists would be fitting it to what I saw.

**A reading of the poetry numbers I do not take at face value.** 15 `reachable` alerts all end in a `filelock` function reached through `BaseFileLock._acquire`, a method overridden in `UnixFileLock`, `SoftFileLock`, `StrictSoftFileLock` and `WindowsFileLock`. Class-hierarchy analysis adds every override as a firm edge, so `WindowsFileLock._acquire` is "reachable" from a Linux program (the witness is in the JSON report of `reachscan scan` on poetry). Whether that is right is exactly what the dynamic ground truth checks; a Windows-only branch that no Linux test executes will show up there as a false positive of `reachable`, and the decision to make CHA edges `weak` is a candidate for the single round of fixes.

**Registries make every registered function reachable.** On `fixtures/sample-repo` (a template that uses `|attr`) `do_attr` is `reachable`, as the milestone asks. So is `do_xmlattr`, which the sample never uses: `jinja2/filters.py` puts all filters in a dict (`DEFAULT_FILTERS`) at import time, the "address taken" rule turns that into an edge from the module body to each filter, and the module is imported by `import jinja2`. The witness shows it: `jinja2:<module> -> jinja2.environment:<module> -> jinja2.defaults:<module> -> jinja2.filters:<module> -> jinja2.filters:do_attr`. Which filter a template calls is decided by text in the template, so a call graph cannot tell `|attr` from `|xmlattr` without analysing templates. I accept this over-approximation (the label stays `reachable`, which is the safe side) and the evaluation measures how often registry-style `reachable` labels are executed by tests.

## 10. Call-graph options I compared

I built my own analysis (section 8) and compared it with the two published tools on the micro-benchmark, `eval/backends_micro.py`, `results/backends_micro.csv`: JARVIS `jarviscg==0.1.0rc7` (Python 3.13, `--decy`) and PyCG `0.0.8` (Python 3.10, because it raises `ImportManagerError` on 3.11+ even for a two-file project; its wheel also ships the package as `PyCG` and imports `pkg_resources`, which setuptools 82 removed). Both analyse one source tree, so the adapter (`eval/cg_backends.py`) copies the project and the unpacked distributions into one tree first.

| tool | cases where the answer is "reachable" (42) found | unreachable twins (29) wrongly "reachable" | wall time for 84 cases (host load 50) |
|---|---|---|---|
| own (`unknown` counted as kept) | 42 | 0 | under 5 ms per case (pytest durations; not timed by the script) |
| JARVIS | 24 | 1 | 5.9 s total |
| PyCG | 21 | 1 | 12.5 s total |

Read this with three cautions. (1) The benchmark is mine and its expectations encode my conservative semantics: a function that is only passed as an argument counts as called ("address taken"), so a tool that records only call sites misses `12_callback_argument`, `38_functools_partial`, `39_thread_target` and `44_class_used_as_value` by definition, not by error. (2) My tool scores 42 of 42 on a benchmark I wrote while writing the tool, and says nothing about real code; that is what the evaluation step is for. (3) Neither tool has a label like `unknown`: on the 13 dynamic cases both answer "unreachable", which is the unsafe answer for a security scanner. The constructs both tools miss (annotated receivers, `super()`, overrides, `property`, `with`, nested functions, module-level symbols, parent-package `__init__`) are the ones a vulnerable library function is usually reached through. The one false positive of both is `21b`: the `__main__` block is run when the module is imported.

## 11. What the three real-project runs showed

`results/timing_step2.csv`, `results/scan_labels_step2.csv`, commands in PROGRESS.md. Cold = empty cache (network: OSV, git, PyPI); warm = the same cache, `--offline`, median of 3. Every run on the shared host at load average 33 to 48, pinned to cores 5-7.

| project (commit) | pins | entries | graph nodes / edges | alerts | cold | warm |
|---|---|---|---|---|---|---|
| healthchecks (486b7b1) | 15 | 38 | 6,590 / 42,570 | 0 (every pin is the current release) | 5.8 s | 2.2 s |
| poetry (3e3f182) | 77 | 5 | 9,364 / 46,955 | 30, all filelock | 28.4 s | 5.1 s |
| beets (34723d8) | 187 | 40 | 16,414 / 83,408 | 30, all filelock | 91.2 s | 15.8 s |
| searxng (4101794), extra | 17 | 69 | 4,844 / 17,387 | 0 | 8.8 s | 2.0 s |
| textual (5e5b7ef), extra | 111 | 28 | 6,648 / 50,350 | 162: 31 reachable, 131 unknown, 0 unreachable | 123.0 s | 7.8 s |

The two extra rows are in `results/timing_step2_more.csv` and `results/scan_labels_step2_more.csv`. The three required runs and the two extra ones are far inside the 60 s warm / 5 min cold budget, but they are not a hard test: the alert sets are small, because current lockfiles are mostly current releases. Cost is dominated by unpacking and parsing the sources of the reached distributions (beets: 61 s of the cold 91 s are downloads, 10 s of the warm 16 s are parsing). The corpus of step 3 is chosen so that vulnerable pins exist.

**What the textual run shows about the hazard rule.** 131 of 162 alerts are `unknown` and none is `unreachable`. 112 of them are dev-tool packages that no entry imports (gitpython 37, filelock 31, virtualenv 21, aiohttp 20, black 3, ...), and what keeps them `unknown` is `textual.app:App.get_driver_class`, which calls `importlib.import_module(driver_import)` on a name read from an environment variable: the argument is unknown, so any installed package could be loaded (H1). That is a correct reading of the code and still a poor result for a scanner: one honest dynamic import turns every unimported dependency into `unknown`. On the three real projects with alerts (poetry, beets, textual) the number of alerts labelled `unreachable` under the default rule is 0 of 222; with the hazard rule off it is 13 (poetry) + 30 (beets) + 113 (textual) = 156 of 222, and the 15 + 0 + 31 `reachable` stay the same (`results/ablation_step2.csv`). I treat this as the main open design question of the evaluation: SPEC E6 will show whether the dynamic ground truth ever contradicts an `unreachable` that the hazard rule had held back, and that number decides whether H1 with a fully unknown argument keeps applying to packages that no module of the program imports.

## 12. The corpus and how the ground truth is made

Everything below is in `results/` (written by `eval/evaluate.py` unless another script is named) and the commands are in PROGRESS.md.

**Selection (SPEC 6.2, frozen in `corpus/repos.json` before any evaluation result; git log shows the order).** The GitHub search returned 1,252 results (two of the 15 result pages were refused with HTTP 403 by the rate limit and not retried). Walked in hash order, the 1,421 candidates (search results and seeds) were rejected or kept by cheap filters: no supported lockfile 694, too few `==` pins 322, Python version 35, fewer than 2 alert groups 85, fewer than 20 test functions 50, size 13, probe failed 11, survivors 211. Of the 121 survivors I tried in the container, 30 were accepted; 37 were rejected as `rejected_heavy` (a pin of torch, tensorflow, jax, CUDA wheels and similar: too large for the disk budget), 45 because fewer than 20 tests passed, 9 because fewer than 90 % of the pins installed as wheels. The format quota (10 per lockfile format) filled only for `uv.lock` in pass 1, so pass 2 added more `uv.lock` repositories: **23 `uv.lock`, 6 `poetry.lock`, 1 `requirements.txt`**. The corpus is therefore a corpus of modern uv and Poetry projects that do not pin a GPU framework. It says little about old `requirements.txt` projects, and nothing about machine-learning training code.

**Running the tests.** Per repository: wheels of the locked versions are installed (`uv pip install --no-deps --only-binary :all:`) into a venv in a container, then `python -m pytest` runs under `coverage` in a second container with `--network none`, no capabilities, a non-root user, 4 GB and 512 processes, cores 5 to 7. Two deviations from SPEC 5.9: the wall limit is 600 s (not 1,500) and one test may take 60 s, because 30 repositories had to fit in a working day on a host at load average 40 to 70; a run that hits the limit is stopped with SIGINT so that pytest prints its summary and coverage saves its data. The project itself is not installed (its build backend would be untrusted code); instead the host writes a text-only `.dist-info` (name, version, console scripts) so that tests that read their own version through `importlib.metadata` still work.

**Coverage core.** `results/coverage_core.csv`: the default tracer takes 1.16x (rich, 10.1 s against 8.7 s) and 1.33x (poetry, 130.8 s against 98.1 s) of the plain pytest time, well under the 3x limit in SPEC 5.9, so the default core stays. `COVERAGE_CORE=sysmon` was faster (7.7 s and 101.6 s) but changed the outcome on rich (954 passed, 2 failed, against 956 passed): a different tracer changed what ran, which is a reason not to mix them. Load average 46 to 53.

**What is counted.** V = alerts with a function symbol (verified or name-only) in an installed pin whose repository's tests ran: 1,492. Z = alerts of V in which a test executed a symbol: 76, in 55 distinct advisory groups, 15 repositories (pypdf 13, soupsieve 10, urllib3 8, pillow 8, mcp 8, requests 5, aiohttp 5, ... all tier T2). **Nine alerts of test-runner packages (pytest and its plugins, pluggy, coverage) are left out of V and Z**: every run executes the runner, so they carry no information about the code under test. Seven of the first 83 positives were pytest alone; counting them would have inflated Z.

## 13. What the evaluation found

**Alert reduction (prod entries, 30 repositories, 2,474 alert groups).** Both tools agree on the alerts: the vulnerable `(name, version)` pins are equal in 30 of 30 lockfiles and every alert group matches by alias (`results/parity.csv`; the one-pin difference in most lockfiles is the project itself, which osv-scanner lists; unstract differs by 10 workspace or git packages). M1 asked for 98 %; this is 100 % on the real corpus, after 6 of 9 on the fixtures where I skip unpinned lines on purpose.

| | alerts | share of 2,474 |
|---|---|---|
| kept: reachable | 454 | 18.4 % |
| kept: unknown | 1,593 | 64.4 % |
| removed: package not imported | 227 | 9.2 % |
| removed: not installed (marker false) | 199 | 8.0 % |
| removed: no path in the call graph | 1 | 0.04 % |

Reduction X = 17.3 % pooled (macro average over repositories 23.3 %, bootstrap 95 % interval 12.2 to 36.6 %, per-repository range 0 to 100 %). **Almost none of it comes from the call graph**: 8.0 points are markers (not installed), 9.2 points are packages that no reached module imports, 0.04 points are a call graph proving that an imported package never reaches the vulnerable function. The unknown share (64 % of all osv-scanner alerts, 78 % of the kept ones) is above the 50 % my own risk table (SPEC 12) named as the point to explain.

**Why unknown dominates: the hazard rule.** Of the 1,593 unknown alerts, 1,087 are `hazard:*`, 344 `unmapped-imported` (mapping failed and the package is imported), 162 `symbol-weak-path`. For the 1,087 hazard alerts, the first hazard sits in project code for 65 % (H1: 426, H2: 284) and in a dependency for 35 % (H1: 346, H3: 22, H2: 9). The ablation (E6, `results/ablations.csv`, `eval/make_plots.py` right panel):

| hazard mode | removed | X | of which no-path | positives (Z=76) labelled unreachable | V alerts called unreachable |
|---|---|---|---|---|---|
| strict (a hazard anywhere) | 229 | 9.3 % | 0 | 0 | 0 |
| default (as shipped) | 427 | 17.3 % | 1 | 0 | 29 |
| direct-only | 795 | 32.1 % | 6 | 0 | 183 |
| imported-only | 806 | 32.6 % | 1 | 0 | 183 |
| off | 1,514 | 61.2 % | 250 | 0 | 801 |

With the rule off the call graph removes 250 alerts (10 %) by itself and no positive is labelled `unreachable`: 801 alerts with a function symbol were called unreachable and a test executed none of them. That is evidence that the rule did not protect any observed positive on this corpus, with Z = 76 the evidence is small, and the tests cannot see what a plugin or an environment variable does in production. **Decision: the default stays as specified** (sound first; DESIGN section 9 explains why each hazard exists); `--hazards imported-only` is a documented option and I report both numbers. I did not change the default for a better headline: the only evidence for relaxing it is the absence of observed positives, which tests under-approximate by construction.

**Soundness against the tests (E4).** Of the 76 positives, `--entries tests` keeps 76 (`reachable` or `unknown`; Wilson 95 % interval 95.2 to 100 %), and labels 71 `reachable` (93.4 %, 85.5 to 97.2 %). The 5 others are `unknown` with basis `symbol-weak-path`: the firm-edge analysis missed them and the weak edges (all methods with the called name, 1 to 20 candidates) caught them. They are soupsieve `CSSMatch` methods (2 alerts, one repository), setuptools `translate_pattern`, starlette `StaticFiles.lookup_path` and pypdf `DictionaryObject._clone`; four have a call site the graph could not bind (a receiver whose type it could not infer), one has no call site named after it in the distribution (`results/false_negatives.csv` with `root_cause`). **No alert-level false negative exists in any configuration** (default, hazards off, imported-only, direct-only: `false_negatives = 0`). Read this carefully: the 100 % is partly the effect of `unknown`, and the number that tests the call graph itself is the 93.4 %, the firm-edge recall on 76 positives. With weak edges dropped the table's Y stays at 76 only because the hazard rule still keeps those alerts `unknown`. I did not run "hazards off and weak edges dropped" together (the scans store labels, not graphs); by construction it would label exactly those 5 `unreachable`, so the bare firm-edge analysis would have 5 false negatives in 76.

**Precision of `reachable` (lower bound).** 71 of 527 `reachable` alerts in V (tests mode, test-runner packages excluded) were executed by a test: 13.5 %. A lower bound, because tests under-approximate. `results/reachable_unexecuted.csv`: of the reachable alerts with no execution, 300 are in modules that did load during the tests (the tests did not call the function) and 156 are in modules that never loaded (a platform branch, an optional feature, a registry entry, or an over-generous edge: CHA overrides and registries count as firm, DESIGN section 9). I cannot separate over-approximation from tests that miss real use without a labelled set, and I do not claim to.

**Function-level soundness of the call graph (E4 secondary, `results/function_soundness.csv`).** Because 76 positives are few, I also asked, for every function of an installed dependency whose body a test executed (80,195 functions after removing the pytest and coverage harness, 25,573), whether the static graph built from the test entries reaches it. Firm edges reach 63.6 %; firm plus weak 85.7 %. The 11,499 misses: 7,089 in a module the graph reached, 4,410 in a module it never reached. A random sample of 600 misses was classified by reading the source (`eval/classify_fn.py`, first match wins): module not imported statically 204 (34 %), unresolved call site 220 (37 %: some call of that name exists but the receiver type is unknown), no static call site at all 90 (15 %: mixin methods such as `redis` commands, visitors called by name, `__call__`), unmodelled dunder 62 (10 %), property 15, metaclass 9. The 204 never-imported modules are plugin, backend and dialect loading (anyio backends, sqlalchemy dialects, pandas internals); those are what H1 and H2 exist for, which is why the alert-level recall is much higher than the function-level one.

**Mapping coverage on the corpus (E1, `results/mapping_coverage_corpus.csv`).** Of 2,474 alerts: 1,693 (68 %) have function symbols (T2 1,688, T1 2, T3 3), 247 (10 %) `not_in_dist`, 207 `no_ref`, 185 `only_tests_or_docs`, 63 `symbol_missing` (the fix touched a function that the installed version does not have: this answers the open question from step 1, 2.5 % of alerts), 39 `no_py_changes`, 30 `no_function`, 8 `fetch_failed`, 2 `pr_not_found`. T3 (pull-request search) contributed 3 mapped alerts and 21 `symbol_missing`: weak evidence for T3, as in the E1 sample.

**Cost (E7, `results/timing.csv`, `results/timing_corpus.csv`, load average 23 to 79, median 52).** Per repository, one prod and one tests analysis from a warm cache: median 17 s and 15 s (maximum 145 s for mcp-agent, 8,379 modules in the tests graph); osv-scanner median 2.6 s (0.9 to 6.9). Cold and warm runs of the real CLI on three corpus repositories (`eval/time_reach.py`): flask 62 s cold / 3.3 s warm, rich 37 s / 10.3 s, ml-intern (177 pins, 237 alerts) 314 s cold / 54 s warm. The cold figure includes downloads and git fetches (233 s of it in the fix and symbol phase for ml-intern); ml-intern is the only run near the budgets of SPEC 5.6 (60 s warm, 5 min cold). The tool is about 7 times slower than osv-scanner on a warm cache; that is the price of the call graph.

**Comparison of call-graph tools on real code (E5, `results/backends.csv`, 12 repositories with at most 80 test files, test entry points; recall = share of project functions that a test executed and the tool reaches).** Own, firm edges: median 0.85; firm plus weak: 0.98; JARVIS (`--decy`): median 0.63, ran on 11 of 12 (crashed with an `AttributeError` on click); PyCG 0.0.8: ran on 1 of 12, crashed with `IndexError` in its own `_get_fun_defaults` on the other 11. The crash is the tool's (I reproduced it on flask's files with the PyCG command line, no adapter involved), probably a function with positional-only or keyword-only defaults; I did not patch a pinned release. Median time per repository 6.4 s (own), 4.4 s (JARVIS), 1.6 s (PyCG, mostly crashing). The adapter first lost flask and click because it did not put the `src/` contents at the top of the merged tree; the table above is the second run, after that fix, and flask went from JARVIS 0.03 to 0.29. Caveats as in section 10: JARVIS has no `unknown`, and "reached" for it means present in its edge list from the test modules.

## 14. The two small corrections of this step, and the one I did not make

**Termination (changed the code).** The first scan of the corpus found two real failures. (1) `gunicorn`: `RecursionError`. A class attribute that aliases itself (`m = B.m`) made method lookup evaluate the lookup it was part of. Fix: a cycle guard around that evaluation (test `test_class_attribute_that_aliases_itself_terminates`, which fails on the old code). (2) `mcp-agent` tests mode: no answer after 1 h 50 min and 4.2 GB. Cause: numerical code in scipy and mpmath reassigns the same variables dozens of times; type inference cuts cycles and, by design, does not memoise a result computed while a cycle was cut, so the same values were recomputed exponentially often. The 600 s budget of SPEC 5.6 was only checked between nodes, never inside one. Fixes: after 50,000 computations inside one node expansion the incomplete result is reused until the node is done (a node that does not get there is computed exactly as before; a test switches the threshold to 0 and checks that no label in the 84-case benchmark changes); the deadline is also checked inside type inference and gives `exceeded = seconds`, hence label `unknown`, basis `budget`; a `RecursionError` inside one node is caught and recorded as an `H2 code` hazard of that node (two sympy modules in mcp-agent: a literal with thousands of nested elements). The 28 scans made before the fix did not reach any of these paths, so I did not redo them; mcp-agent now takes 100 s (prod) and 115 s (tests). The price is that type inference in a pathological node may miss a value; the hazard keeps alerts there `unknown`.

**What I did not change.** SPEC 6 allows one round of call-graph fixes after the first false-negative review, and I did not use it. The alert-level review found no false negative to fix. The function-level review found six classes that do not share a cheap fix (the biggest, modules loaded by plugin mechanisms, is what the hazard rule answers; the next, unresolved call sites, is the open problem of type inference in Python). Tuning the graph to raise a function-level recall, with no alert-level failure to point at, would be fitting the tool to this corpus, and every scan would have to be redone. The numbers in `results/` are therefore from one round.

## 15. Limits of this evaluation

- **N = 30 and its mix** (23 uv, 6 poetry, 1 requirements; no GPU-framework projects; two of them, fastapi_mcp and click, have no entry point the tool recognises and run in `library` mode, where every public function is an entry: the most generous setting).
- **Z = 76 positives in 55 advisory groups**, from one tracer on one Python version (3.12), tier T2 only. Concentrated: pypdf and soupsieve are 23 of 76. The soundness figures have wide intervals and say nothing about vulnerabilities in code that tests do not run.
- **Ground truth is an under-approximation of use.** A negative proves nothing; a positive is certain. So recall is measured against what the tests exercise, and precision is a lower bound.
- **X depends on the hazard rule** (9 % to 61 %), and the default was chosen for soundness, not for the headline.
- **Timing is at load 23 to 79 on shared cores**; ratios are more reliable than seconds.
- **One host, one day.** OSV data and PyPI changed nothing between the baseline and my queries within a run, but I did not rerun on another day.

## 16. Product: SARIF, pull-request mode, the Action

**What a pull request needs is a difference, not a list.** A scan of a real project prints hundreds of alerts (median 64.5 per repository on the corpus, 3 to 290). A comment with all of them on every pull request would be ignored within a week, which is the problem the tool exists to fix. So `reachscan diff` compares two scans and lists only what the pull request adds.

**Alert identity is (advisory group id, package).** Not the version: a pull request that moves `jinja2` from 3.1.2 to 3.1.3 should not report the advisories that still apply to both as new. Not the label alone: an alert that was `unknown` in the base and is `reachable` in the head is new, because the change (a new call, a new import) is what made the vulnerable function reachable. The rule: an alert is new if the head has it with a counted label (`reachable`; also `unknown` with `--include-unknown`) and the base does not have it with a counted label. Tested on all five cases (already reachable, unknown becomes reachable, unreachable pin, same advisory in another package, an alert that became less reachable).

**The base is scanned, not stored.** The Action checks out the pull request's base commit into a temporary `git worktree` and scans it with the same cache. Alternative considered: store the last scan of the default branch as an artifact. It needs a second workflow, goes stale after every merge, and cannot answer for a branch that was cut earlier. The cost is one more scan per pull request, which is cheap with a warm cache (median 2.9 s per corpus repository for the mapping phase, `results/timing.csv`); the cache is restored with `actions/cache` keyed on the lockfile hashes. A base without any lockfile (the pull request adds the first one) is an empty report, not an error. A base commit that is not in the clone is exit code 2 with the hint `fetch-depth: 0`.

**`fail-on` defaults to `reachable` in `diff` and in the Action.** A new `unknown` alert is the normal outcome of any dependency bump in a project with one dynamic import (section 9), so failing on it by default would make the check unusable; `--fail-on unknown` is there for projects that want it, and then `unknown` alerts are listed as well. Outside a pull request (a push) there is no base, every counted alert of the head is listed, and nothing is posted.

**Dry run and what is not tested.** The entrypoint reads everything from environment variables, so `tests/test_action.py` runs it in-process against a repository built by `fixtures/make_fixture.sh` (a base commit and two branches). The tests use a socket guard that fails on any connection, so they also show that the run uses no network, and a fake `gh` that records its arguments, so they show that dry run never calls `gh` and that a real run calls `gh pr comment <number> --body-file <file>`. Not tested: the YAML of `action.yml`, `actions/setup-python`, `actions/cache` and the real `gh` against a real pull request. I did not publish anything and never contacted GitHub's pull-request API, so those parts have only been checked for YAML syntax. The recorded cache `fixtures/cache` (960 KB: OSV answers, the five fix commits as hunks and old-side sources, and the unpacked jinja2 3.1.2 and markupsafe 2.1.3 files, jinja2 under its BSD-3 licence) is what makes the tests hermetic; without it the earlier sample-repo tests were skipped on a fresh clone.

**The comment shows the witness path.** At most 10 frames (the first 5 and the last 5 when longer), because a developer decides in seconds whether the path is plausible. The path is the shortest firm path, not the only one.

**SARIF (SPEC 10.2) and what I did not do.**
- One rule per advisory group, one result per alert that is not `unreachable` (`error` for reachable, `warning` for unknown). Suppressed alerts are left out of SARIF instead of being exported as suppressed results: code scanning would show them in its "closed" tab and I would be sending hundreds of results nobody asked for. The JSON report has them all (`--show-all` for the table).
- `security-severity` comes from the OSV severity word (CRITICAL 9.5, HIGH 8.0, MODERATE 5.5, LOW 3.0). SPEC said "CVSS base score when known": OSV carries a vector string, and computing a base score from a CVSS v3 or v4 vector is a second piece of code to get right (v4 needs the lookup tables). A mapped number is coarser and honest about it.
- The primary location is the pin's line in the lockfile (the thing the developer can change). The code flow is the witness path: project frames carry the real file and the line of the `def`; dependency frames carry the path inside the unpacked wheel (`jinja2/filters.py`), which GitHub cannot open because that file is not in the repository. Only the frame text is useful there. To have the locations, the report grew a field `witness_locations` next to `witness`.
- Validated against the official 2.1.0 schema with `jsonschema` (Draft 4, as the schema says), and a second test shows the validator rejects a document with a bad level and one without `version` (a validator that accepts everything would also pass the first test).

**The label `reachable` is a statement about the whole call path, the comment says so.** On the fixture, the comment for the `do_attr` advisory is right, and the comments for two `do_xmlattr` advisories are correct only in a weak sense: the project never uses that filter, and Jinja registers every filter in a table when it is imported (section 9). A developer who reads the witness (`jinja2.filters:<module> -> jinja2.filters:do_xmlattr`) can see the reason. I kept it because the alternative is to hide what the tool cannot tell apart.

## 17. What I would change first

1. **The hazard rule** (section 13): the default keeps X at 17 %. Option `--hazards imported-only` gives 33 % with the same zero false negatives on 76 positives. Before changing the default I would want ground truth that does not come from tests (for example a few hundred alerts verified by running a small exercising script against the installed library).
2. **Make class-hierarchy overrides weak** (`WindowsFileLock._acquire` on Linux). The function-level numbers say firm-only recall is 63.6 %, so making more edges weak would lower `reachable` further; I did not try it because it would turn the one precision problem I can name into a recall problem I cannot measure well.
3. **Receiver types** (37 % of the function-level misses are call sites whose receiver type the graph could not infer). Python needs a real type inference pass; mine is deliberately local.
4. **An offline matcher** against the OSV dump, so a first run works without network, and `Pipfile.lock`, `pdm.lock`, `pylock.toml`.
5. **Template-aware or registry-aware edges** for libraries like Jinja, where the label depends on text outside Python.
