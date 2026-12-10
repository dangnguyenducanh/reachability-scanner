import textwrap

from reachscan.fixes import CommitInfo, FileChange, FixInfo, parse_diff
from reachscan.symbols import extract, map_file, repo_path_to_module

OLD = textwrap.dedent('''\
    """module doc"""
    import os
    from x import y

    PATTERN = 1  # module level


    def plain(a):
        """doc of plain"""
        b = a + 1
        return b


    class K:
        attr = 5

        def method(self):
            def inner():
                return 1
            return inner()

        @staticmethod
        def deco():
            return 2


    async def coro():
        return 3
''')


def fc(hunks, added=None, old=OLD, path="pkg/mod.py"):
    added = added if added is not None else [["    changed"]] * len(hunks)
    return FileChange(path, hunks, old, added)


def syms(change):
    hits, note = map_file(change)
    return {f"{k}:{q}" for k, q in hits}, note


def test_line_in_function_body_maps_to_that_function():
    assert syms(fc([(10, 1, 10, 1)]))[0] == {"function:plain"}                   # `b = a + 1`


def test_method_and_nested_def_fold_into_outermost():
    assert syms(fc([(18, 1, 18, 1)]))[0] == {"function:K.method"}                # line of `return 1` inside inner()


def test_decorator_line_belongs_to_the_function():
    assert syms(fc([(22, 1, 22, 1)]))[0] == {"function:K.deco"}                  # @staticmethod


def test_async_function():
    assert syms(fc([(28, 1, 28, 1)]))[0] == {"function:coro"}


def test_module_and_class_body_lines_are_module_kind():
    assert syms(fc([(5, 1, 5, 1)]))[0] == {"module:<module>"}                    # PATTERN = 1
    assert syms(fc([(15, 1, 15, 1)]))[0] == {"module:<module>"}                  # attr = 5 in the class body


def test_comment_blank_and_docstring_only_hunks_are_dropped():
    assert syms(fc([(5, 1, 5, 1)], [["# only a comment now"]]))[0] == {"module:<module>"}   # code line -> comment: still a code change
    assert syms(fc([(9, 1, 9, 2)], [["    new doc line", "    more"]]))[0] == set()           # docstring text
    assert syms(fc([(3, 0, 4, 1)], [["# comment"]]))[0] == set()
    assert syms(fc([(7, 1, 7, 1)], [[""]]))[0] == set()                                        # blank line


def test_import_only_hunk_is_kept_and_flagged():
    hits, _ = map_file(fc([(2, 1, 2, 1)]))
    assert list(hits) == [("module", "<module>")] and hits[("module", "<module>")].only_imports


def test_pure_insertion_rules():
    # inside a function body
    assert syms(fc([(10, 0, 11, 1)], [["    x = 1"]]))[0] == {"function:plain"}
    # after the last line of a function, indented deeper than its def: still its body
    assert syms(fc([(11, 0, 12, 1)], [["        return 2"]]))[0] == {"function:plain"}
    # new top-level function between definitions: no old function owns it
    assert syms(fc([(11, 0, 12, 3)], [["def new():", "    pass", ""]]))[0] == set()
    # new method after the last method of a class: method indent equals the previous def's indent
    assert syms(fc([(24, 0, 25, 2)], [["    def m2(self):", "        pass"]]))[0] == set()
    # git puts an insertion after trailing blank lines: still the function's body
    assert syms(fc([(12, 0, 13, 1)], [["    x = 1"]]))[0] == {"function:plain"}


def test_insertion_inside_docstring_is_dropped():
    src = 'def f():\n    """first\n    second\n    """\n    return 1\n'
    assert syms(fc([(2, 0, 3, 1)], [["    inserted doc line"]], old=src))[0] == set()      # between docstring lines
    assert syms(fc([(4, 0, 5, 1)], [["    x = 1"]], old=src))[0] == {"function:f"}          # after the docstring: code


def test_unparseable_old_source_falls_back_to_module():
    s, note = syms(fc([(1, 1, 1, 1)], old="def broken(:\n  pass\n"))
    assert s == {"module:<module>"} and note == "old source does not parse"


def test_functions_inside_if_blocks_are_symbols():
    src = "import sys\nif sys.version_info > (3,):\n    def f():\n        return 1\nelse:\n    def f():\n        return 2\n"
    assert syms(fc([(4, 1, 4, 1)], old=src))[0] == {"function:f"}


def test_repo_path_to_module_longest_suffix_first():
    mods = {"jinja2": "jinja2/__init__.py", "jinja2.filters": "jinja2/filters.py", "utils": "utils.py"}
    assert repo_path_to_module("src/jinja2/filters.py", mods) == "jinja2.filters"
    assert repo_path_to_module("jinja2/__init__.py", mods) == "jinja2"
    assert repo_path_to_module("docs/conf.py", mods) is None
    assert repo_path_to_module("lib/markdown2.py", {"markdown2": "m.py"}) == "markdown2"


def fix_of(change):
    return FixInfo("G", "T2", [CommitInfo("o/r", "a" * 40, [change], 1)], None)


def test_extract_verified_name_only_missing_and_not_in_dist():
    new_installed = OLD                                                    # same text: deleted lines are present
    mods = {"pkg.mod": "pkg/mod.py"}
    res = extract(fix_of(fc([(10, 1, 10, 1)])), mods, lambda rel: new_installed)
    assert [(s.qualname, s.confidence) for s in res.symbols] == [("plain", "verified")] and res.reason is None
    other = new_installed.replace("b = a + 1", "b = totally_different(a)")
    res = extract(fix_of(fc([(10, 1, 10, 1)])), mods, lambda rel: other)
    assert res.symbols[0].confidence == "name-only"                        # name exists, deleted line does not
    res = extract(fix_of(fc([(10, 1, 10, 1)])), mods, lambda rel: "def other():\n    pass\n")
    assert res.symbols == [] and res.reason == "symbol_missing"
    res = extract(fix_of(fc([(10, 1, 10, 1)], path="elsewhere/zzz.py")), mods, lambda rel: OLD)
    assert res.symbols == [] and res.reason == "not_in_dist"
    res = extract(fix_of(fc([(5, 1, 5, 1)])), mods, lambda rel: OLD)
    assert res.symbols[0].kind == "module" and res.symbols[0].confidence == "module-only"


def test_extract_skips_test_files_and_flags_broad_fixes():
    mods = {"pkg.mod": "pkg/mod.py"}
    res = extract(fix_of(fc([(10, 1, 10, 1)], path="tests/test_mod.py")), mods, lambda rel: OLD)
    assert res.symbols == [] and res.reason == "no_symbols"
    funcs = "".join(f"def f{i}():\n    return {i}\n\n" for i in range(20))
    hunks = [(2 + 3 * i, 1, 2 + 3 * i, 1) for i in range(20)]
    res = extract(fix_of(fc(hunks, old=funcs)), mods, lambda rel: funcs)
    assert len(res.symbols) == 20 and res.broad_fix


def test_parse_diff_does_not_confuse_removed_lines_with_headers():
    diff = ("diff --git a/x.py b/x.py\nindex 1..2 100644\n--- a/x.py\n+++ b/x.py\n"
            "@@ -3,2 +3,2 @@ def f():\n--- a comment that starts with dashes\n-old\n+++ increment\n+new\n"
            "diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n@@ -0,0 +1,1 @@\n+x\n")
    got = parse_diff(diff)
    assert list(got) == ["x.py"] and got["x.py"][0] == [(3, 2, 3, 2)] and got["x.py"][1] == [["++ increment", "new"]]


def test_module_suffix_prefers_the_longest_match():
    mods = {"a.b": "a/b.py", "b": "b.py"}
    assert repo_path_to_module("a/b.py", mods) == "a.b"


def test_version_bump_hunk_is_not_vulnerable_code():
    old = '__version__ = "1.0"\n\n\ndef f():\n    return 1\n'
    assert syms(fc([(1, 1, 1, 1)], [['__version__ = "1.1"']], old=old))[0] == set()
    assert syms(fc([(5, 1, 5, 1)], [["    return 2"]], old=old))[0] == {"function:f"}
