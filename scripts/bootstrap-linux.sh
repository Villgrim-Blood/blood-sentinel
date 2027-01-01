#!/usr/bin/env bash
set -euo pipefail
version="${1:-0.0.30}"
case "$version" in
  0.0.29) expected=9b79537d6096747979ea1d63d92a14aacd4a041ab8e1b4c6e8e74329ab421083;;
  0.0.30) expected=634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab;;
  *) echo "Unsupported version" >&2; exit 2;;
esac
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo "Only Linux x86_64 bootstrap supported" >&2; exit 2; }
cd "$(dirname "$0")/.."
mkdir -p .toolchains
dest="$PWD/.toolchains/$version"
[[ ! -e "$dest" ]] || { echo "Toolchain already exists: $dest; verify it or remove explicitly" >&2; exit 2; }
tmp=$(mktemp -d "$PWD/.toolchains/tmp.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
curl --fail --location --proto '=https' --tlsv1.2 --max-time 180 -o "$tmp/blood.tar.gz" "https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz"
printf '%s  %s\n' "$expected" "$tmp/blood.tar.gz" | sha256sum --check -
mkdir "$tmp/extracted"
tar -xzf "$tmp/blood.tar.gz" -C "$tmp/extracted"
test -x "$tmp/extracted/blood"
mv "$tmp/extracted" "$dest"
"$dest/blood" --version
