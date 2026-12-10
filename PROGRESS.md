# Progress

## Status
- 2026-12-10: SPEC.md, .gitignore, LICENSE, pyproject.toml, eval/requirements-*.txt written. Build step 1 has not started.
- Build steps: 4 (see SPEC.md section 15).
- No background jobs, containers or downloads are left running by this step. Scratch work (a PyCG/JARVIS probe, the OSV dump used for statistics) lives outside the repo and is not needed again; the dump is re-downloaded by `eval/mapping_coverage.py`.

## Decisions
Full table with reasons: SPEC.md section 2. Short list:
1. Product is stdlib plus `packaging`; scanner evaluated on Python 3.13 (`.venv`), supports >= 3.11 (3.11 cannot parse PEP 695/701 syntax used by dependencies).
2. Own AST call graph; JARVIS 0.1.0rc7 and PyCG 0.0.8 only as comparison (PyCG crashes on 3.11+, needs a Python 3.10 venv and a `pycg` -> `PyCG` symlink).
3. OSV HTTP API for matching (cached); the PyPI dump only for the mapping-coverage statistic.
4. Fix commits via plain `git fetch --depth 2 origin <sha>`; vulnerable symbols = old-side enclosing functions of non-trivial changed lines; three mapping tiers (GIT range, commit URL, PR search by "(#n)").
5. Labels `reachable` / `unknown` / `unreachable` (+ `not_applicable` for malware); weak edges and region-limited dynamic hazards give `unknown`.
6. Ground truth: repos' own tests under `coverage` in `python:3.12-slim`, `--network none`, wheels only, Python 3.12. Static comparison uses test entry points; the alert-reduction number uses production entry points.
7. Corpus rule pre-registered (SHA-256 hash order, quotas of 10 per lockfile format, owner cap 3) and frozen in `corpus/repos.json` before any result.
8. Baseline osv-scanner v2.7.1 release binary, checksum fb7dab19...; downloading and running it is done in build step 1.
9. "Hand-verified" in the CV bullet is reworded to "executed by the projects' own test suites, verified automatically".
10. Cores 5-7 only; Docker `--cpuset-cpus 5-7 --memory 6g`; data under `data/` <= 10 GB.

## Homework facts used by the spec (measured 2026-12-10)
- OSV PyPI dump: 27,243 records, 12,169 `MAL-`; of 14,453 non-malware non-withdrawn advisories 8,527 (59.0 %) have a GitHub commit URL or GIT range.
- `git fetch --depth 2 origin <sha>` works against github.com (1.2 s, 424 KB).
- Container probe: `python:3.12-slim` with the host `uv` mounted installs wheels into a bind-mounted venv, and the venv runs with `--network none`.
- Lockfiles exist at the root of: fastapi/full-stack-fastapi-template, paperless-ngx, mealie, sentry, poetry, textual, beets, zulip, saleor, airflow, pydantic-ai, browser-use, open-webui (uv.lock or poetry.lock); healthchecks, searxng, netbox, home-assistant (requirements.txt).
- Attempt to download and run the osv-scanner binary during spec writing was blocked by the tool permission layer, so its CLI flags and JSON shape are unverified; step 1 verifies them.

## Open items for the build
- Confirm osv-scanner flags and JSON shape (SPEC 6.3).
- Measure coverage core (ctrace vs sysmon) on two repos (SPEC 5.9).
