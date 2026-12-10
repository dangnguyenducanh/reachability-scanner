# Design notes and trade-offs

This file records why `reachscan` is built the way it is, what I considered and dropped, and where the design is known to be weak.
It grows with the build: this version covers the foundations (inventory, advisories, fix commits, vulnerable symbols) and the reachability part (entry points, call graph, labels, hazards). Evaluation, SARIF and the Action are added when they exist. SPEC.md has the full contract; this file has the reasons and the failure modes.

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
