#!/usr/bin/env bash
# Pre-commit locale: verifiche veloci (non sostituiscono CI).
# Uso: bash scripts/pre-commit.sh <check>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

check="${1:-}"

case "$check" in
  cargo-fmt)
    cargo fmt --all --check
    ;;
  shellcheck)
    shellcheck scripts/*.sh
    ;;
  pairing-codes)
    node scripts/check-pairing-codes.mjs
    ;;
  tsc-web)
    (cd web && npx tsc --noEmit)
    ;;
  tsc-mobile)
    (cd mobile && npx tsc --noEmit)
    ;;
  tsc-extension)
    (cd browser-extension && npx tsc --noEmit)
    ;;
  tsc-shared-ui)
    (cd shared-ui-ts && npx tsc --noEmit)
    ;;
  typos)
    typos || true
    ;;
  *)
    echo "Uso: $0 {cargo-fmt|shellcheck|pairing-codes|tsc-web|tsc-mobile|tsc-extension|tsc-shared-ui|typos}" >&2
    exit 1
    ;;
esac