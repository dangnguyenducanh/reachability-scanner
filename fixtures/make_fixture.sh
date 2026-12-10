#!/bin/sh
# Builds a git repository for the pull-request tests and the Action demo under $1 (must not exist yet):
#   main      the base: depends on markupsafe only, no vulnerable pin
#   feature   the pull request: pins jinja2==3.1.2 and calls Jinja's `attr` filter (the do_attr advisory becomes reachable)
#   pin-only  a pull request that pins jinja2==3.1.2 but never imports it (all its advisories are unreachable)
# The recorded cache that answers every OSV, git and PyPI request offline is fixtures/cache.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest=$1
mkdir "$dest"
cd "$dest"
git init -q -b main .
git config user.name "fixture"
git config user.email "fixture@example.invalid"
cp -r "$here/pr-demo/base/." .
git add -A && git commit -q -m "base: no vulnerable pin"
git checkout -q -b feature
cp -r "$here/pr-demo/head/." .
git add -A && git commit -q -m "add jinja2 and render a report with the attr filter"
git checkout -q main
git checkout -q -b pin-only
cp "$here/pr-demo/head/requirements.txt" requirements.txt
git add -A && git commit -q -m "pin jinja2 without using it"
git checkout -q main
