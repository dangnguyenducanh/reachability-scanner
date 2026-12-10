from pathlib import Path

from reachscan.callgraph import MAIN, MODULE, Program
from reachscan.entrypoints import find_entries, project_modules, project_roots


def make(tmp: Path, files: dict[str, str]) -> tuple[Program, Path]:
    for rel, text in files.items():
        f = tmp / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    prog = Program()
    prog.add(project_modules(tmp), None)
    return prog, tmp


def nodes(e) -> set:
    return set(e.nodes)


def test_console_script_main_guard_and_routes(tmp_path):
    prog, root = make(tmp_path, {
        "pyproject.toml": '[project]\nname="x"\n[project.scripts]\nxcli = "pkg.cli:main"\n',
        "src/pkg/__init__.py": "",
        "src/pkg/cli.py": "def main():\n    pass\n",
        "src/pkg/web.py": "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef index():\n    return 1\n\ndef helper():\n    pass\n",
        "src/pkg/tool.py": "def run():\n    pass\n\nif __name__ == '__main__':\n    run()\n",
    })
    e = find_entries(prog, root, "prod")
    assert e.mode == "prod"
    got = nodes(e)
    assert ("pkg.cli", "main") in got and ("pkg.web", "index") in got
    assert ("pkg.tool", MODULE) in got and ("pkg.tool", MAIN) in got
    assert ("pkg.web", "helper") not in got                    # an undecorated helper is not an entry
    assert ("pkg.cli", MODULE) in got                          # a function entry imports its module first


def test_src_layout_module_names(tmp_path):
    _prog, root = make(tmp_path, {"pyproject.toml": "[project]\nname='x'\n", "src/pkg/a.py": "", "tests/test_a.py": ""})
    names = set(project_modules(root))
    assert "pkg.a" in names and "tests.test_a" in names and "src.pkg.a" not in names
    assert project_roots(root)[0].name == "src"


def test_django_files_and_main_module(tmp_path):
    prog, root = make(tmp_path, {"manage.py": "import os\n", "site/wsgi.py": "", "site/__init__.py": "",
                                 "pkg/__main__.py": "print(1)\n", "pkg/__init__.py": ""})
    got = nodes(find_entries(prog, root, "prod"))
    assert ("manage", MODULE) in got and ("site.wsgi", MODULE) in got
    assert ("pkg.__main__", MODULE) in got and ("pkg.__main__", MAIN) in got


def test_setup_py_literal_entry_points(tmp_path):
    prog, root = make(tmp_path, {
        "setup.py": "from setuptools import setup\nsetup(name='x', entry_points={'console_scripts': ['xx = tool:go']})\n",
        "tool.py": "def go():\n    pass\n"})
    assert ("tool", "go") in nodes(find_entries(prog, root, "prod"))


def test_no_entry_falls_back_to_library_and_says_so(tmp_path):
    prog, root = make(tmp_path, {"lib/__init__.py": "", "lib/core.py": "def api():\n    pass\n\ndef _private():\n    pass\n\nclass K:\n    def m(self):\n        pass\n    def _n(self):\n        pass\n"})
    e = find_entries(prog, root, "prod")
    assert e.mode == "library" and e.notes
    got = nodes(e)
    assert ("lib.core", "api") in got and ("lib.core", "K.m") in got
    assert ("lib.core", "_private") not in got and ("lib.core", "K._n") not in got


def test_tests_mode(tmp_path):
    prog, root = make(tmp_path, {
        "pkg/__init__.py": "", "pkg/core.py": "def f():\n    pass\n",
        "tests/__init__.py": "",
        "tests/conftest.py": "import pytest\n\n@pytest.fixture\ndef thing():\n    return 1\n\ndef pytest_configure(config):\n    pass\n\ndef helper():\n    pass\n",
        "tests/test_core.py": "import unittest\n\ndef test_one():\n    pass\n\ndef not_a_test():\n    pass\n\nclass TestK:\n    def test_two(self):\n        pass\n\nclass Base(unittest.TestCase):\n    def setUp(self):\n        pass\n    def test_three(self):\n        pass\n",
    })
    got = nodes(find_entries(prog, root, "tests"))
    for want in [("tests.test_core", "test_one"), ("tests.test_core", "TestK.test_two"), ("tests.test_core", "Base.setUp"),
                 ("tests.test_core", "Base.test_three"), ("tests.conftest", "thing"), ("tests.conftest", "pytest_configure")]:
        assert want in got, want
    assert ("tests.test_core", "not_a_test") not in got and ("tests.conftest", "helper") not in got
    assert ("pkg.core", "f") not in got                          # project code is reached only through the tests


def test_manual_entry_and_unknown_module(tmp_path):
    prog, root = make(tmp_path, {"a.py": "def f():\n    pass\n"})
    e = find_entries(prog, root, "prod", ["a:f", "nope:g"])
    assert e.mode == "manual" and ("a", "f") in nodes(e) and any("nope:g" in n for n in e.notes)
