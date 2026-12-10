"""Download the wheel or sdist of a pinned version and unpack the Python sources only.

The archive is never installed or imported.  Only a whitelist of member names is
extracted, with a zip-slip guard, a link guard and size limits (SPEC 5.5).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from .inventory import Pkg
from .osv import OfflineCacheMiss

PYPI = "https://pypi.org/pypi"
MAX_TOTAL = 300 * 2**20
MAX_MEMBER = 20 * 2**20
MAX_DOWNLOAD = 250 * 2**20
_KEEP_SUFFIX = (".py", ".pyi")
_KEEP_NAMES = {"METADATA", "RECORD", "entry_points.txt", "top_level.txt", "PKG-INFO"}


class SourceUnavailable(Exception):
    """No usable archive; the alert is labelled `unknown` with basis `source-unavailable`."""


def wanted(name: str) -> bool:
    base = PurePosixPath(name).name
    return name.endswith(_KEEP_SUFFIX) or base in _KEEP_NAMES


def unsafe(name: str, is_link: bool) -> bool:
    """zip-slip and link guard for one member name."""
    p = PurePosixPath(name.replace("\\", "/"))
    return is_link or p.is_absolute() or ".." in p.parts or re.match(r"^[A-Za-z]:", name) is not None


def extract_archive(archive: Path, dest: Path) -> tuple[list[str], list[str]]:
    """Extract whitelisted, safe members.  Returns (extracted names, rejected names)."""
    done, rejected, total = [], [], 0
    dest = dest.resolve()

    def write(name: str, opener, size: int) -> None:
        nonlocal total
        if size > MAX_MEMBER:
            raise SourceUnavailable(f"member too large: {name}")
        target = (dest / name).resolve()
        if dest not in target.parents:  # belt and braces on top of unsafe()
            rejected.append(name)
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with opener() as src, open(target, "wb") as out:
            while chunk := src.read(1 << 16):
                written += len(chunk)
                if written > MAX_MEMBER:
                    raise SourceUnavailable(f"member too large: {name}")
                out.write(chunk)
        total += written
        if total > MAX_TOTAL:
            raise SourceUnavailable("archive too large when unpacked")
        done.append(name)

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for i in z.infolist():
                if i.is_dir() or not wanted(i.filename):
                    continue
                link = stat.S_ISLNK(i.external_attr >> 16)
                if unsafe(i.filename, link):
                    rejected.append(i.filename)
                    continue
                write(i.filename, lambda i=i: z.open(i), i.file_size)
    else:
        with tarfile.open(archive) as t:
            for m in t:
                if not m.isfile() and not (m.issym() or m.islnk()):
                    continue
                if not wanted(m.name):
                    continue
                if unsafe(m.name, m.issym() or m.islnk()):
                    rejected.append(m.name)
                    continue
                write(m.name, lambda m=m: t.extractfile(m), m.size)
    return done, rejected


def _wheel_rank(fn: str) -> int | None:
    """Lower is better; None = not a wheel we want."""
    if not fn.endswith(".whl"):
        return None
    if re.search(r"-py[23]\d*(\.py3\d*)?-none-any\.whl$", fn) or fn.endswith("-none-any.whl"):
        return 0
    if "cp312" in fn and "manylinux" in fn and "x86_64" in fn:
        return 1
    return 2


def choose_file(urls: list[dict]) -> dict | None:
    urls = [u for u in urls if not u.get("yanked")]
    wheels = sorted((u for u in urls if _wheel_rank(u["filename"]) is not None),
                    key=lambda u: (_wheel_rank(u["filename"]), u["filename"]))
    if wheels:
        return wheels[0]
    return next((u for u in urls if u.get("packagetype") == "sdist"), None)


def _roots_for_sdist(dest: Path, names: list[str]) -> list[str]:
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    if len(tops) != 1:
        return ["."]
    top = tops.pop()
    # `src/` and `lib/` layouts (setup.py package_dir) keep the importable names one level below the repo root
    for sub in ("src", "lib"):
        d = dest / top / sub
        if d.is_dir() and any((c / "__init__.py").is_file() or c.suffix == ".py" for c in d.iterdir()):
            return [f"{top}/{sub}"]
    return [top]


class Sources:
    def __init__(self, cache_dir: Path, offline: bool = False, refresh: bool = False):
        self.dir = Path(cache_dir) / "pkgsrc"
        self.offline, self.refresh = offline, refresh
        self.http_requests = 0
        self._locks: dict[tuple[str, str], threading.Lock] = {}
        self._guard = threading.Lock()

    def _get(self, url: str, to: Path | None = None):
        if self.offline:
            raise OfflineCacheMiss(url)
        self.http_requests += 1
        req = urllib.request.Request(url, headers={"User-Agent": "reachscan/0.1"})
        with urllib.request.urlopen(req, timeout=120) as r:
            if to is None:
                return json.load(r)
            h, n = hashlib.sha256(), 0
            with open(to, "wb") as f:
                while chunk := r.read(1 << 16):
                    n += len(chunk)
                    if n > MAX_DOWNLOAD:
                        raise SourceUnavailable("download too large")
                    h.update(chunk)
                    f.write(chunk)
            return h.hexdigest()

    def fetch(self, pkg: Pkg) -> Path:
        """Return the directory with the unpacked sources of name==version (downloading if needed)."""
        with self._guard:  # alerts of one package are analysed in parallel threads: download it once
            lock = self._locks.setdefault((pkg.name, pkg.version), threading.Lock())
        with lock:
            return self._fetch(pkg)

    def _fetch(self, pkg: Pkg) -> Path:
        dest = self.dir / pkg.name / pkg.version
        manifest = dest / ".manifest.json"
        if manifest.is_file() and not self.refresh:
            return dest
        try:
            meta = self._get(f"{PYPI}/{pkg.name}/{pkg.version}/json")
        except urllib.error.HTTPError as e:
            raise SourceUnavailable(f"PyPI {e.code}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise SourceUnavailable(f"PyPI unreachable: {e}") from e
        chosen = choose_file(meta.get("urls", []))
        if not chosen:
            raise SourceUnavailable("no wheel or sdist on PyPI")
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        tmp = Path(tempfile.mkdtemp(prefix="dl-", dir=self.dir))
        try:
            archive = tmp / chosen["filename"]
            digest = self._get(chosen["url"], archive)
            if digest != chosen["digests"]["sha256"]:
                raise SourceUnavailable("sha256 mismatch")
            names, rejected = extract_archive(archive, dest)
        except (urllib.error.URLError, TimeoutError, zipfile.BadZipFile, tarfile.TarError) as e:
            shutil.rmtree(dest, ignore_errors=True)
            raise SourceUnavailable(str(e)) from e
        except SourceUnavailable:
            shutil.rmtree(dest, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        is_wheel = chosen["filename"].endswith(".whl")
        manifest.write_text(json.dumps({
            "name": pkg.name, "version": pkg.version, "filename": chosen["filename"], "sha256": digest,
            "layout": "wheel" if is_wheel else "sdist-guess",
            "roots": ["."] if is_wheel else _roots_for_sdist(dest, names),
            "rejected": rejected,
        }, indent=1))
        return dest


def module_files(dest: Path) -> dict[str, str]:
    """module name -> path relative to `dest`, for every .py file under the manifest roots."""
    manifest = json.loads((dest / ".manifest.json").read_text())
    out: dict[str, str] = {}
    for root in manifest["roots"]:
        base = dest / root
        for dirpath, _dirs, files in os.walk(base):
            for f in files:
                if not f.endswith(".py"):
                    continue
                full = Path(dirpath) / f
                rel = full.relative_to(base).with_suffix("")
                parts = list(rel.parts)
                if parts[-1] == "__init__":
                    parts.pop()
                if parts:
                    out[".".join(parts)] = str(full.relative_to(dest))
    return out
