# E8: the Action's entrypoint on the fixture repository

Command: `PYTHONNOUSERSITE=1 taskset -c 5-7 .venv/bin/python eval/action_demo.py results/action_demo.md`. Base = `main` (depends on markupsafe only). Both branches add `jinja2==3.1.2`, which has 5 OSV advisory groups; `feature` also renders a template with the `attr` filter, `pin-only` never imports Jinja. Offline from the recorded cache `fixtures/cache`, dry run (the comment goes to a file, `gh` is not called). Seconds include the scan of the base commit in a temporary worktree and of the head.

| branch | exit code | alerts in head (reachable / unknown / unreachable) | new reachable alerts listed | SARIF results | seconds | load average (start, end) |
|---|---|---|---|---|---|---|
| feature | 1 | 3 / 2 / 0 | 3 | 5 | 0.4 | 55.7, 55.7 |
| pin-only | 0 | 0 / 0 / 5 | 0 | 0 | 0.2 | 55.7, 55.7 |

Comment the Action would post for `feature`:

~~~markdown
### reachscan: 3 new reachable vulnerabilities

Entry points: prod (3). `reachable` means a call path from an entry point reaches a function that the fix changed.

**GHSA-cpwx-vrp4-4pq7** in `jinja2==3.1.2`: reachable (symbol-path), fixed in 3.1.6
Jinja2 vulnerable to sandbox breakout through attr filter selecting format method
Vulnerable: `jinja2.filters:do_attr`

```
demo_app.cli:<module>
  -> demo_app.render:<module>
  -> jinja2:<module>
  -> jinja2.environment:<module>
  -> jinja2.defaults:<module>
  -> jinja2.filters:<module>
  -> jinja2.filters:do_attr
```

**GHSA-h5c8-rqwp-cp95** in `jinja2==3.1.2`: reachable (symbol-path), fixed in 3.1.3
Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
Vulnerable: `jinja2.filters:do_xmlattr`

```
demo_app.cli:<module>
  -> demo_app.render:<module>
  -> jinja2:<module>
  -> jinja2.environment:<module>
  -> jinja2.defaults:<module>
  -> jinja2.filters:<module>
  -> jinja2.filters:do_xmlattr
```

**GHSA-h75v-3vvj-5mfj** in `jinja2==3.1.2`: reachable (symbol-path), fixed in 3.1.4
Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
Vulnerable: `jinja2.filters:<module>`, `jinja2.filters:do_xmlattr`

```
demo_app.cli:<module>
  -> demo_app.render:<module>
  -> jinja2:<module>
  -> jinja2.environment:<module>
  -> jinja2.defaults:<module>
  -> jinja2.filters:<module>
  -> jinja2.filters:do_xmlattr
```
~~~

Comment for `pin-only` (posted only if there is something new; here it is just the job summary line):

~~~markdown
reachscan: this change adds no reachable vulnerable dependency code.
~~~
