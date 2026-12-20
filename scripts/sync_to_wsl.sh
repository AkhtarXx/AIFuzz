#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
DST="${2:-$HOME/AIFuzz}"

if [ ! -f "${SRC}/aifuzz/validator.py" ]; then
  echo "source does not look like the AIFuzz repo: ${SRC}" >&2
  exit 1
fi

mkdir -p "${DST}"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete \
    --exclude 'artifacts/' --exclude '__pycache__/' --exclude '.pytest_cache/' \
    --exclude '*.pyc' \
    "${SRC}/" "${DST}/"
else
  rm -rf "${DST}"
  cp -r "${SRC}/." "${DST}/"
  rm -rf "${DST}/artifacts"
fi

echo "synced ${SRC} -> ${DST}"
