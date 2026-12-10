import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from reachscan import sources as S
from reachscan.sources import SourceUnavailable, choose_file, extract_archive, module_files


def make_zip(path: Path, members: dict, links: dict | None = None):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
        for name, target in (links or {}).items():
            i = zipfile.ZipInfo(name)
            i.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(i, target)


def test_zip_slip_and_links_are_rejected(tmp_path):
    z = tmp_path / "evil.whl"
    make_zip(z, {"pkg/ok.py": "x = 1\n", "../escape.py": "boom", "/abs.py": "boom", "pkg/../../up.py": "boom",
                 "pkg/data.bin": "not wanted", "pkg-1.0.dist-info/METADATA": "Name: pkg\n"},
             links={"pkg/link.py": "/etc/passwd"})
    dest = tmp_path / "out"
    done, rejected = extract_archive(z, dest)
    assert sorted(done) == ["pkg-1.0.dist-info/METADATA", "pkg/ok.py"]
    assert sorted(rejected) == ["../escape.py", "/abs.py", "pkg/../../up.py", "pkg/link.py"]
    assert not (tmp_path / "escape.py").exists() and not (dest / "pkg" / "link.py").exists()
    assert not any(p.name == "abs.py" for p in tmp_path.rglob("*"))


def test_tar_slip_and_symlink_rejected(tmp_path):
    t = tmp_path / "evil.tar.gz"
    with tarfile.open(t, "w:gz") as tf:
        for name, data in {"top/pkg/ok.py": b"x=1\n", "../escape.py": b"boom"}.items():
            i = tarfile.TarInfo(name)
            i.size = len(data)
            tf.addfile(i, io.BytesIO(data))
        l = tarfile.TarInfo("top/pkg/link.py")
        l.type, l.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(l)
    done, rejected = extract_archive(t, tmp_path / "out")
    assert done == ["top/pkg/ok.py"] and sorted(rejected) == ["../escape.py", "top/pkg/link.py"]
    assert not (tmp_path / "escape.py").exists()


def test_member_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "MAX_MEMBER", 100)
    z = tmp_path / "big.whl"
    make_zip(z, {"pkg/big.py": "#" * 500})
    with pytest.raises(SourceUnavailable):
        extract_archive(z, tmp_path / "out")


def test_total_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "MAX_TOTAL", 150)
    z = tmp_path / "many.whl"
    make_zip(z, {f"pkg/m{i}.py": "#" * 100 for i in range(3)})
    with pytest.raises(SourceUnavailable):
        extract_archive(z, tmp_path / "out")


def u(fn, kind="bdist_wheel", **kw):
    return {"filename": fn, "packagetype": kind, "url": "u/" + fn, **kw}


def test_file_choice_prefers_pure_wheel_then_manylinux312_then_any_wheel_then_sdist():
    pure = u("a-1-py3-none-any.whl")
    ml = u("a-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl")
    mac = u("a-1-cp312-cp312-macosx_10_9_x86_64.whl")
    sd = u("a-1.tar.gz", "sdist")
    assert choose_file([sd, mac, ml, pure])["filename"] == pure["filename"]
    assert choose_file([sd, mac, ml])["filename"] == ml["filename"]
    assert choose_file([sd, mac])["filename"] == mac["filename"]
    assert choose_file([sd])["filename"] == sd["filename"]
    assert choose_file([u("a-1-py3-none-any.whl", yanked=True)]) is None


def test_module_names_from_wheel_and_sdist_layouts(tmp_path):
    w = tmp_path / "w"
    (w / "pkg" / "sub").mkdir(parents=True)
    for f in ("pkg/__init__.py", "pkg/mod.py", "pkg/sub/__init__.py", "pkg/sub/x.py", "single.py"):
        (w / f).write_text("")
    (w / ".manifest.json").write_text('{"roots": ["."]}')
    assert set(module_files(w)) == {"pkg", "pkg.mod", "pkg.sub", "pkg.sub.x", "single"}
    s = tmp_path / "s"
    (s / "top-1.0" / "lib").mkdir(parents=True)
    (s / "top-1.0" / "lib" / "markdown2.py").write_text("")
    (s / ".manifest.json").write_text('{"roots": ["top-1.0/lib"]}')
    assert set(module_files(s)) == {"markdown2"}


def test_sdist_roots_guess(tmp_path):
    (tmp_path / "t-1" / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "t-1" / "src" / "pkg" / "__init__.py").write_text("")
    assert S._roots_for_sdist(tmp_path, ["t-1/src/pkg/__init__.py"]) == ["t-1/src"]
    assert S._roots_for_sdist(tmp_path, ["t-1/pkg/__init__.py", "other/x.py"]) == ["."]


def test_concurrent_fetch_of_one_package_downloads_it_once(tmp_path, monkeypatch):
    import hashlib
    import threading
    from reachscan.inventory import Pkg
    z = tmp_path / "src.whl"
    make_zip(z, {"pkg/__init__.py": "x = 1\n", "pkg-1.0.dist-info/METADATA": "Name: pkg\n"})
    digest = hashlib.sha256(z.read_bytes()).hexdigest()
    calls = []

    def fake_get(self, url, to=None):
        calls.append(url)
        if to is None:
            return {"urls": [{"filename": "pkg-1.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "https://f/pkg.whl",
                              "digests": {"sha256": digest}}]}
        to.write_bytes(z.read_bytes())
        return digest
    monkeypatch.setattr(S.Sources, "_get", fake_get)
    src = S.Sources(tmp_path / "cache")
    out = []
    ts = [threading.Thread(target=lambda: out.append(src.fetch(Pkg("pkg", "1.0", None, "r")))) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(set(out)) == 1 and len(calls) == 2                       # one JSON request, one archive download
    assert set(module_files(out[0])) == {"pkg"}
    assert S.Sources(tmp_path / "cache", offline=True).fetch(Pkg("pkg", "1.0", None, "r")) == out[0]   # cache hit
