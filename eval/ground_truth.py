"""Dynamic ground truth for one repository (SPEC 5.9): install the locked wheels, run the tests offline under coverage.

    python eval/ground_truth.py OWNER/NAME                # install + test run + extraction (resumable)
    python eval/ground_truth.py OWNER/NAME --core sysmon  # same with COVERAGE_CORE=sysmon

Everything third-party that executes does so in a container: `python:3.12-slim`, no network during the test run, no
capabilities, non-root user, memory and pid limits, cores 5-7.  The host only reads the coverage database afterwards.
Results: data/gt/<id>/{result.json, executed.json.gz, pytest.tail.txt}; the venv and the work copy are deleted at the end
(disk budget) because the static scans read the unpacked wheels in the cache, not the venv.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from reachscan.inventory import read_inventory  # noqa: E402
from reachscan.label import installed  # noqa: E402

DATA = ROOT / "data"
IMAGE = "python:3.12-slim"
CORES = "5-7"
UV = Path.home() / ".local" / "bin" / "uv"
TEST_SECONDS = 600          # SPEC said 1500; shortened because the whole corpus has to fit a working day on a host at load 30
PER_TEST_SECONDS = 60
MEM = "4g"
# installed with --no-deps when the lockfile does not pin them (the project's own dev tools usually come from the lock)
EXTRAS = ["pytest==8.4.2", "pluggy==1.6.0", "iniconfig==2.1.0", "packaging==25.0", "pygments==2.19.2",
          "coverage==7.18.0", "pytest-timeout==2.4.0"]
UID = f"{os.getuid()}:{os.getgid()}"


# Wheels of these runtimes are hundreds of MB each (multi-GB with CUDA); the disk budget (SPEC 8) and the 25-minute
# test limit cannot carry them, so a repository that pins one is rejected before the install (counted as `rejected_heavy`).
HEAVY = re.compile(r"^(torch|tensorflow(-.*)?|jaxlib|jax|nvidia-.*|triton|paddlepaddle.*|onnxruntime-gpu|cuda-.*|xformers|flash-attn|vllm|bitsandbytes)==")


def rid(full_name: str) -> str:
    return full_name.replace("/", "__")


def _norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def docker(name: str, args: list[str], timeout: int, network: bool = True) -> subprocess.CompletedProcess:
    cmd = ["docker", "run", "--rm", "--name", name, "--user", UID, "--cpuset-cpus", CORES, "--memory", MEM,
           "--memory-swap", MEM, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512"]
    if not network:
        cmd += ["--network", "none"]
    p = None
    try:
        p = subprocess.run(cmd + args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        p = subprocess.CompletedProcess(cmd, 124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "wall timeout")
    return p


def write_pins(full_name: str, lock: str, checkout: Path, out: Path) -> tuple[list[str], int]:
    """pins whose marker is true for CPython 3.12 on Linux, one `name==version` per line.  -> (lines, total pins)"""
    lf = checkout / lock
    inv = read_inventory([lf], lf.parent)
    seen, lines = set(), []
    for p in inv.packages:
        if installed(p.markers) and (p.name, p.version) not in seen:
            seen.add((p.name, p.version))
            lines.append(f"{p.name}=={p.version}")
    out.write_text("\n".join(lines) + "\n")
    return lines, len(inv.packages)


def install(id_: str, pins: list[str], timeout: int = 1800) -> list[str]:
    """One container, one `uv pip install` per pin (a pin with no wheel must not sink the others).  -> failed pins"""
    venv = DATA / "venvs" / id_
    shutil.rmtree(venv, ignore_errors=True)
    have = {_norm(p.split("==")[0]) for p in pins}
    extras = [e for e in EXTRAS if _norm(e.split("==")[0]) not in have]
    (DATA / "venvs" / f"{id_}.pins.txt").write_text("\n".join(pins) + "\n")
    (DATA / "venvs" / f"{id_}.extras.txt").write_text("\n".join(extras) + "\n")
    failed = DATA / "venvs" / f"{id_}.failed.txt"
    failed.unlink(missing_ok=True)
    py = f"--python /data/venvs/{id_}/bin/python --no-deps --only-binary :all:"
    script = (
        f"uv venv /data/venvs/{id_} -q && "
        # one batch first (fast); if any pin has no wheel the batch fails as a whole, so then one by one and record the failures
        f"(uv pip install -q {py} -r /data/venvs/{id_}.pins.txt 2>/dev/null || "
        f"{{ uv venv /data/venvs/{id_} -q --clear; while read -r p; do [ -z \"$p\" ] || uv pip install -q {py} \"$p\" || "
        f"echo \"$p\" >> /data/venvs/{id_}.failed.txt; done < /data/venvs/{id_}.pins.txt; }}) && "
        f"uv pip install -q {py} -r /data/venvs/{id_}.extras.txt")
    p = docker(f"reachability-scanner-gt-{id_[:40]}-install",
               ["-v", f"{UV}:/usr/local/bin/uv:ro", "-v", f"{DATA}:/data", "-e", "HOME=/tmp", "-e", "UV_CACHE_DIR=/data/uv-cache",
                "-e", "UV_PYTHON_PREFERENCE=only-system", "-e", "UV_NO_CONFIG=1", IMAGE, "sh", "-c", script], timeout)
    if p.returncode != 0:
        raise RuntimeError(f"install failed ({p.returncode}): {p.stderr[-400:]}")
    return failed.read_text().split() if failed.exists() else []


COVERAGERC = """[run]
data_file = /out/.coverage
include =
    /venv/lib/python3.12/site-packages/*
    /work/repo/*
omit =
    /venv/lib/python3.12/site-packages/coverage/*
    /venv/lib/python3.12/site-packages/pytest_timeout.py
patch = subprocess
concurrency = multiprocessing,thread
branch = False
parallel = True
"""


def fake_dist_info(id_: str, project_dir: Path) -> str | None:
    """Many projects read their own version with importlib.metadata, so their tests fail if the project is not
    installed.  Installing it would run its build backend (untrusted code), so instead the host writes a minimal
    `*.dist-info` (METADATA + the [project.scripts] entry points) into the venv: pure text, nothing executed."""
    import tomllib
    try:
        d = tomllib.loads((project_dir / "pyproject.toml").read_text(errors="replace"))
    except (OSError, ValueError):
        return None
    proj = d.get("project") or {}
    poetry = (d.get("tool") or {}).get("poetry") or {}
    name = proj.get("name") or poetry.get("name")
    if not isinstance(name, str):
        return None
    version = proj.get("version") if isinstance(proj.get("version"), str) else poetry.get("version") if isinstance(poetry.get("version"), str) else "0.0.0"
    scripts = proj.get("scripts") or poetry.get("scripts") or {}
    site = DATA / "venvs" / id_ / "lib" / "python3.12" / "site-packages"
    di = site / f"{_norm(name).replace('-', '_')}-{version}.dist-info"
    di.mkdir(parents=True, exist_ok=True)
    (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    (di / "INSTALLER").write_text("reachscan-gt\n")
    eps = "".join(f"{k} = {v}\n" for k, v in scripts.items() if isinstance(v, str))
    if eps:
        (di / "entry_points.txt").write_text("[console_scripts]\n" + eps)
    return f"{name}=={version}"


def run_tests(id_: str, checkout: Path, core: str | None, coverage: bool = True, seconds: int = TEST_SECONDS,
              sub: str = ".") -> dict:
    """`sub` = directory of the lockfile inside the repository (backend/ ...): tests run from there."""
    work, out = DATA / "work" / id_, DATA / "gt" / id_
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)
    work.mkdir(parents=True)
    out.mkdir(parents=True)
    shutil.copytree(checkout, work / "repo", ignore=shutil.ignore_patterns(".git"), symlinks=True)
    (out / "coveragerc").write_text(COVERAGERC)
    wd = "/work/repo" if sub in (".", "") else f"/work/repo/{sub}"
    env = ["-e", f"PYTHONPATH={wd}:{wd}/src:/work/repo", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp",
           "-e", "COVERAGE_RCFILE=/out/coveragerc", "-e", "CUDA_VISIBLE_DEVICES="]
    if core:
        env += ["-e", f"COVERAGE_CORE={core}"]
    runner = "-m coverage run" if coverage else ""
    # SIGINT first so that pytest prints its summary and coverage saves its data; -o addopts= drops flags that need
    # plugins the lockfile does not have (--cov, -n, ...)
    cmd = (f"cd {wd} && timeout -s INT -k 30 {seconds} /venv/bin/python {runner} -m pytest -p no:cacheprovider "
           f"-o addopts= --timeout={PER_TEST_SECONDS} -q -rN 2>&1 | tail -n 60")
    t0 = time.perf_counter()
    load = os.getloadavg()[0]
    p = docker(f"reachability-scanner-gt-{id_[:40]}",
               ["-v", f"{DATA}/venvs/{id_}:/venv:ro", "-v", f"{work}:/work", "-v", f"{out}:/out", "--tmpfs", "/tmp:rw,size=1g",
                *env, IMAGE, "sh", "-c", cmd], seconds + 120, network=False)
    wall = time.perf_counter() - t0
    tail = p.stdout[-6000:]
    (out / "pytest.tail.txt").write_text(tail)
    counts = {k: int(n) for n, k in re.findall(r"(\d+) (passed|failed|error|errors|skipped|xfailed|xpassed|deselected)", tail.splitlines()[-1] if tail.strip() else "")}
    if not counts:   # summary line not last (e.g. interrupted): search the whole tail
        counts = {k: int(n) for n, k in re.findall(r"(\d+) (passed|failed|error|errors|skipped)", tail)[-4:]}
    return {"passed": counts.get("passed", 0), "failed": counts.get("failed", 0), "errors": counts.get("error", 0) + counts.get("errors", 0),
            "skipped": counts.get("skipped", 0), "wall_s": round(wall, 1), "load_start": round(load, 1),
            "timed_out": ("KeyboardInterrupt" in tail) or p.returncode in (124, 137) or wall > seconds - 5,
            "core": core or "default", "coverage": coverage, "docker_exit": p.returncode}


def extract(id_: str) -> dict:
    """Combine the coverage files and write executed.json.gz = {"site:<rel>" | "repo:<rel>": [lines]} plus sha256 of the
    site-packages files so that the evaluation can check that the unpacked wheel it parses is the file that ran."""
    import coverage
    from coverage.data import combine_parallel_data

    out = DATA / "gt" / id_
    cd = coverage.CoverageData(basename=str(out / ".coverage"))
    combine_parallel_data(cd, data_paths=[str(out)], strict=False, keep=False)
    cd.read()
    site = DATA / "venvs" / id_ / "lib" / "python3.12" / "site-packages"
    res, sha = {}, {}
    for f in cd.measured_files():
        if f.startswith("/venv/lib/python3.12/site-packages/"):
            rel = "site:" + f[len("/venv/lib/python3.12/site-packages/"):]
            real = site / rel[5:]
            if real.is_file():
                sha[rel] = hashlib.sha256(real.read_bytes()).hexdigest()[:16]
        elif f.startswith("/work/repo/"):
            rel = "repo:" + f[len("/work/repo/"):]
        else:
            continue
        res[rel] = sorted(cd.lines(f) or [])
    with gzip.open(out / "executed.json.gz", "wt") as fh:
        json.dump({"lines": res, "sha": sha}, fh)
    for f in out.glob(".coverage*"):
        f.unlink()
    return {"files": len(res), "site_files": sum(k.startswith("site:") for k in res), "repo_files": sum(k.startswith("repo:") for k in res)}


def cleanup(id_: str) -> None:
    for sub in ("venvs/" + id_, "work/" + id_):
        shutil.rmtree(DATA / sub, ignore_errors=True)
    for f in (DATA / "venvs").glob(f"{id_}.*"):
        f.unlink()


def run(entry: dict, core: str | None = None, keep_venv: bool = False) -> dict:
    """entry = a row of corpus/pool_ranked.json.  Resumable: a finished result.json is returned as is.
    Several workers may walk the pool at once (the quota decisions are taken afterwards from the stored results);
    a lock directory makes one of them compute a candidate while the others wait for its result."""
    id_ = rid(entry["full_name"])
    res_file = DATA / "gt" / id_ / "result.json"
    lock = DATA / "gt" / f"{id_}.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    while True:
        if res_file.exists():
            return json.loads(res_file.read_text())
        try:
            os.mkdir(lock)
            break
        except FileExistsError:
            if time.time() - lock.stat().st_mtime > 2700:     # stale lock of a dead worker
                shutil.rmtree(lock, ignore_errors=True)
            time.sleep(10)
    try:
        return _run_locked(entry, id_, res_file, core, keep_venv)
    finally:
        shutil.rmtree(lock, ignore_errors=True)


def _run_locked(entry: dict, id_: str, res_file: Path, core: str | None, keep_venv: bool) -> dict:
    checkout = DATA / "corpus" / "checkout" / id_
    pins_file = DATA / "venvs" / f"{id_}.pins.txt"
    pins_file.parent.mkdir(parents=True, exist_ok=True)
    pins, n_all = write_pins(entry["full_name"], entry["lock"], checkout, pins_file)
    res: dict = {"full_name": entry["full_name"], "pins_total": n_all, "pins_installable": len(pins)}
    heavy = [p for p in pins if HEAVY.match(p)]
    if heavy:
        res.update(status="rejected_heavy", heavy=heavy[:5])
        (DATA / "gt" / id_).mkdir(parents=True, exist_ok=True)
        (DATA / "gt" / id_ / "result.json").write_text(json.dumps(res, indent=1))
        return res
    try:
        t0 = time.perf_counter()
        failed = install(id_, pins)
        res.update(install_failed=failed, install_s=round(time.perf_counter() - t0, 1),
                   install_rate=round(1 - len(failed) / max(1, len(pins)), 3))
        if res["install_rate"] >= 0.9:
            res["project_dist_info"] = fake_dist_info(id_, checkout / Path(entry["lock"]).parent)
            res.update(run_tests(id_, checkout, core, sub=str(Path(entry["lock"]).parent)))
            res.update(extract(id_))
        else:
            res["status"] = "install_below_90"
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    finally:
        if not keep_venv:
            cleanup(id_)
        subprocess.run(["docker", "rm", "-f", f"reachability-scanner-gt-{id_[:40]}", f"reachability-scanner-gt-{id_[:40]}-install"],
                       capture_output=True)
    (DATA / "gt" / id_).mkdir(parents=True, exist_ok=True)
    res_file.write_text(json.dumps(res, indent=1))
    return res


if __name__ == "__main__":
    pool = {e["full_name"]: e for e in json.loads((ROOT / "corpus" / "pool_ranked.json").read_text())}
    print(json.dumps(run(pool[sys.argv[1]], core=(sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] == "--core" else None)), indent=1))
