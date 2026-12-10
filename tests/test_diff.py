import json

from reachscan import diffmode


def alert(id_, label, package="jinja2", witness=None, **kw):
    a = {"id": id_, "package": package, "version": "3.1.2", "label": label, "basis": "symbol-path", "summary": "s",
         "fixed_versions": ["3.1.6"], "symbols": [], "witness": witness or []}
    a.update(kw)
    return a


def rep(*alerts):
    return {"alerts": list(alerts), "entries": {"mode": "prod", "count": 1}}


def ids(new):
    return [a["id"] for a in new]


def test_alert_already_reachable_in_base_is_not_new():
    assert diffmode.new_alerts(rep(alert("A", "reachable")), rep(alert("A", "reachable"))) == []


def test_unknown_becoming_reachable_is_new():
    assert ids(diffmode.new_alerts(rep(alert("A", "unknown")), rep(alert("A", "reachable")))) == ["A"]


def test_unreachable_pin_is_not_new_and_unknown_needs_the_flag():
    head = rep(alert("A", "unreachable"), alert("B", "unknown"))
    assert diffmode.new_alerts(rep(), head) == []
    assert ids(diffmode.new_alerts(rep(), head, include_unknown=True)) == ["B"]


def test_same_advisory_in_another_package_is_new():
    assert ids(diffmode.new_alerts(rep(alert("A", "reachable", "x")), rep(alert("A", "reachable", "y")))) == ["A"]


def test_alert_that_got_less_reachable_is_not_new():
    assert diffmode.new_alerts(rep(alert("A", "reachable")), rep(alert("A", "unknown")), True) == []


def test_comment_lists_id_package_fix_and_at_most_ten_frames():
    w = [f"m{i}:f" for i in range(25)]
    md = diffmode.markdown([alert("GHSA-x", "reachable", witness=w)], rep())
    assert "GHSA-x" in md and "`jinja2==3.1.2`" in md and "3.1.6" in md
    lines = [l for l in md.splitlines() if l.strip().lstrip("-> ").startswith("m")]
    assert len(lines) == 10 and "15 frames omitted" in md and "m0:f" in md and "m24:f" in md


def test_comment_without_new_alerts_is_one_line():
    assert diffmode.markdown([], rep()).count("\n") == 1


def test_diff_command_on_two_scan_files(tmp_path, capsys):
    from reachscan.cli import main
    base = {**rep(), "inventory": {}}
    head = rep(alert("A", "reachable", witness=["p:f", "jinja2:g"]), alert("B", "unknown"))
    (tmp_path / "b.json").write_text(json.dumps(base))
    (tmp_path / "h.json").write_text(json.dumps(head))
    args = ["diff", "--base", str(tmp_path / "b.json"), "--head", str(tmp_path / "h.json")]
    assert main(args) == 1                                    # default --fail-on reachable
    out = capsys.readouterr().out
    assert "**A**" in out and "**B**" not in out              # unknown is listed only on request
    assert main(args + ["--fail-on", "none"]) == 0
    capsys.readouterr()
    assert main(args + ["--include-unknown", "--format", "json", "--fail-on", "none"]) == 0
    assert [a["id"] for a in json.loads(capsys.readouterr().out)] == ["A", "B"]
