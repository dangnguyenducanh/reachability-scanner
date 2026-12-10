"""Pull-request mode: which reachable alerts does the head add compared with the base (SPEC 5.10).

An alert is identified by (advisory group id, package).  It is *new* when the head has it with a label that
counts (`reachable`, and `unknown` with `include_unknown`) and the base does not have it with a label that counts.
So a call added in the pull request that makes an `unknown` alert `reachable` is new; a pinned, unused package
(`unreachable`) is not; an alert that was already `reachable` before the pull request is not.
"""
from __future__ import annotations

MAX_FRAMES = 10


def counted(include_unknown: bool) -> set[str]:
    return {"reachable", "unknown"} if include_unknown else {"reachable"}


def new_alerts(base: dict, head: dict, include_unknown: bool = False) -> list[dict]:
    labels = counted(include_unknown)
    before = {(a["id"], a["package"]) for a in base["alerts"] if a["label"] in labels}
    return [a for a in head["alerts"] if a["label"] in labels and (a["id"], a["package"]) not in before]


def _frames(witness: list[str]) -> list[str]:
    if len(witness) <= MAX_FRAMES:
        return witness
    return witness[:5] + [f"... ({len(witness) - MAX_FRAMES} frames omitted)"] + witness[-5:]


def markdown(new: list[dict], head: dict, include_unknown: bool = False) -> str:
    """The pull-request comment.  Empty list: one line, so that the caller can decide not to post it."""
    what = "reachable or unknown" if include_unknown else "reachable"
    if not new:
        return f"reachscan: this change adds no {what} vulnerable dependency code.\n"
    out = [f"### reachscan: {len(new)} new {what} vulnerabilit{'y' if len(new) == 1 else 'ies'}", "",
           f"Entry points: {head['entries']['mode']} ({head['entries']['count']}). "
           "`reachable` means a call path from an entry point reaches a function that the fix changed.", ""]
    for a in new:
        fixed = ", ".join(a["fixed_versions"]) or "no fixed version known"
        out.append(f"**{a['id']}** in `{a['package']}=={a['version']}`: {a['label']} ({a['basis']}), fixed in {fixed}")
        if a["summary"]:
            out.append(a["summary"])
        if a["symbols"]:
            out.append("Vulnerable: " + ", ".join(f"`{s['module']}:{s['qualname']}`" for s in a["symbols"][:5]))
        if a["witness"]:
            out += ["", "```"] + [f"{'  -> ' if i else ''}{f}" for i, f in enumerate(_frames(a["witness"]))] + ["```"]
        out.append("")
    return "\n".join(out).rstrip() + "\n"
