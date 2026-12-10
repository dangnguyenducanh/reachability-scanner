"""The JARVIS / PyCG adapter (eval/cg_backends.py): skipped when the comparison venvs were not built."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
import cg_backends as cgb  # noqa: E402


def make(tmp: Path) -> list[Path]:
    (tmp / "proj").mkdir()
    (tmp / "proj" / "app.py").write_text("from otherlib import run\n\ndef main():\n    run()\n\ndef dead():\n    other()\n")
    (tmp / "dist" / "otherlib").mkdir(parents=True)
    (tmp / "dist" / "otherlib" / "__init__.py").write_text("from vulnlib import danger\n\ndef run():\n    danger()\n")
    (tmp / "dist" / "vulnlib.py").write_text("def danger():\n    return 1\n\ndef other():\n    return 2\n")
    return [tmp / "proj", tmp / "dist"]


def test_reached_is_a_plain_bfs():
    edges = {"a": ["b"], "b": ["c"], "x": ["y"]}
    assert cgb.reached(edges, ["a"]) == {"a", "b", "c"}


@pytest.mark.parametrize("name,venv", [("jarvis", ".venv-jarvis"), ("pycg", ".venv-pycg")])
def test_backend_finds_cross_package_edge_and_not_the_dead_one(name, venv, tmp_path):
    if not (ROOT / venv).is_dir():
        pytest.skip(f"{venv} not built (see eval/requirements-*.txt)")
    r = cgb.run_backend(name, make(tmp_path), ["app.py"], timeout=60)
    assert r["ok"], r["error"]
    got = cgb.reached(r["edges"], ["app.main"])
    assert "vulnlib.danger" in got
    assert "vulnlib.other" not in got


def test_failure_is_reported_not_raised(tmp_path):
    if not (ROOT / ".venv-jarvis").is_dir():
        pytest.skip("not built")
    r = cgb.run_backend("jarvis", [tmp_path], ["missing.py"], timeout=30)
    assert r["ok"] is False and r["error"]
