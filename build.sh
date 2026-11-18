#!/usr/bin/env bash
set -e

build_dir="$(mktemp -d)"
trap 'rm -rf "$build_dir"' EXIT

uv build --out-dir "$build_dir"
python3.13 -m pip install --force-reinstall "$build_dir"/*.whl
