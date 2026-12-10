#!/bin/sh
# Shallow checkouts of the real projects used for the step-2 timing and label runs (not the evaluation corpus).
# Commits are pinned; plain git, no tokens.  Run from the repository root.
set -e
mkdir -p data/scan-repos
fetch() {  # name url sha
  d=data/scan-repos/$1
  [ -d "$d/.git" ] || git init -q "$d"
  git -C "$d" -c credential.helper= fetch -q --depth 1 "$2" "$3"
  git -C "$d" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
fetch healthchecks https://github.com/healthchecks/healthchecks 486b7b1911277690937a81568a7751dead47e1d2
fetch poetry       https://github.com/python-poetry/poetry      3e3f1827b91d1c9b11be8fe6a8bcdb59732d2bfe
fetch beets        https://github.com/beetbox/beets             34723d89499a067a3956295efafd34ebfbd820d1
fetch searxng      https://github.com/searxng/searxng           41017942909eb759cf3f0ed820d7b8001582ef0a
fetch textual      https://github.com/Textualize/textual        5e5b7ef58b8c5572c13a3ff9027d756623661495
