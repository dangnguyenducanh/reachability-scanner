# Design notes and trade-offs

This file records why `reachscan` is built the way it is, what I considered and dropped, and where the design is known to be weak.
It grows with the build: this version covers the foundations (inventory, advisories, fix commits, vulnerable symbols). The call graph and the labelling rule are added when they exist. SPEC.md has the full contract; this file has the reasons and the failure modes.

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
3. *Class bodies and module level.* A changed line outside every `def` gives the symbol `<module>` with confidence `module-only` (a regex edited in a lexer table, a field of a dataclass). "The module was imported" is weak evidence of exposure, so these are reported separately and cannot, alone, make an alert `reachable` in the labelling step.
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
