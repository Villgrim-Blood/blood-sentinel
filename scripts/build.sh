#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="${BLOOD_BIN:-$PWD/.toolchains/0.0.30/blood}"
version=$("$compiler" --version)
case "$version" in "blood 0.0.29 "*|"blood 0.0.30 "*) ;; *) echo "Unsupported Blood compiler: $version" >&2; exit 2;; esac
mkdir -p build
"$compiler" build --offline -o build/sentinel-core
