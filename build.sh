#!/usr/bin/env bash
set -euo pipefail

build_dir="$(mktemp -d)"
trap 'rm -rf "$build_dir"' EXIT

uv build --out-dir "$build_dir"
uv pip install --python .venv/bin/python --no-deps --reinstall "$build_dir"/*.whl
