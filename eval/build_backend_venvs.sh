#!/bin/sh
# Build the two isolated venvs used by eval/cg_backends.py (comparison only; the product does not need them).
# Run from the repository root:  taskset -c 5-7 sh eval/build_backend_venvs.sh
set -e
export PYTHONNOUSERSITE=1
uv venv --python 3.13 .venv-jarvis
uv pip install --python .venv-jarvis/bin/python -r eval/requirements-jarvis.txt
uv venv --python /usr/bin/python3.10 .venv-pycg
uv pip install --python .venv-pycg/bin/python -r eval/requirements-pycg.txt
ln -sfn PyCG .venv-pycg/lib/python3.10/site-packages/pycg
