#!/usr/bin/env bash
# Build the three SQLite shells this case compares, with AddressSanitizer.
# Usage: build.sh OUTPUT_DIR        Needs: curl, unzip, patch, and cc with ASan.
set -euo pipefail

out=${1:?usage: build.sh OUTPUT_DIR}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

fetch() { # URL SHA256 VERSION
  local zip=$work/$3.zip
  curl -fsSL --retry 3 -o "$zip" "$1"
  [ "$(sha256 "$zip")" = "$2" ] || { echo "build.sh: checksum mismatch for $1" >&2; exit 1; }
  unzip -qj "$zip" -d "$work/$3"
}

compile() { # VERSION
  mkdir -p "$out/$1"
  "${CC:-cc}" -O0 -g -w -fsanitize=address -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION \
    "$work/$1/shell.c" "$work/$1/sqlite3.c" -o "$out/$1/sqlite3" -lm
}

fetch https://www.sqlite.org/2019/sqlite-amalgamation-3300100.zip \
  adf051d4c10781ea5cfabbbc4a2577b6ceca68590d23b58b8260a8e24cc5f081 3.30.1
fetch https://www.sqlite.org/2020/sqlite-amalgamation-3310000.zip \
  75836c58be49e9aba539d36e80e72f432e9dedff46618ad2a3adfe5730400bed 3.31.0
cp -R "$work/3.30.1" "$work/3.30.1-first-fix"
patch -s -d "$work/3.30.1-first-fix" -p1 < "$here/first-fix.patch"

pids=()
for version in 3.30.1 3.30.1-first-fix 3.31.0; do compile "$version" & pids+=($!); done
for pid in "${pids[@]}"; do wait "$pid"; done
echo "built: $out"
