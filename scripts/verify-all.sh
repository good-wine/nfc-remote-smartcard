#!/usr/bin/env bash
# Esegue l'intera catena di verifica nell'ordine usato da CI.
# Uso: bash scripts/verify-all.sh [--skip-e2e]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SKIP_E2E="${1:-0}"
if [ "${1:-}" = "--skip-e2e" ]; then
  SKIP_E2E=1
fi

echo "== [1/7] cargo fmt --all --check =="
cargo fmt --all --check

echo "== [2/7] shellcheck scripts/*.sh =="
shellcheck scripts/*.sh

echo "== [3/7] cargo test -p nfc-core --all-features --locked =="
cargo test -p nfc-core --all-features --locked

echo "== [4/7] cargo test -p nfc-desktop --all-features --locked =="
cargo test -p nfc-desktop --all-features --locked

echo "== [5/7] cargo test -p nfc-core-wasm --locked =="
cargo test -p nfc-core-wasm --locked

echo "== [6/7] cargo clippy --workspace --all-features --locked -- -D warnings =="
cargo clippy --workspace --all-features --locked -- -D warnings

echo "== [7/7] tsc --noEmit su tutti i frontend =="
(cd web && npx tsc --noEmit)
(cd mobile && npx tsc --noEmit)
(cd browser-extension && npx tsc --noEmit)
(cd shared-ui-ts && npx tsc --noEmit)

echo "== Guard di sicurezza 2026 =="
SKIP_CLIPPY=1 bash scripts/guard-security-2026.sh

echo "== Contratto pairing Rust<->TS =="
node scripts/check-pairing-codes.mjs

echo "== Test accessibilità (axe-core) — se engine in ascolto =="
if curl -sf -o /dev/null "${NFC_BASE:-http://localhost:8080}/v1/status" 2>/dev/null; then
  (cd web && NFC_BASE="${NFC_BASE:-http://localhost:8080}" npx playwright test tests/a11y.spec.mjs)
else
  echo "   (saltato: engine non in ascolto su ${NFC_BASE:-http://localhost:8080})"
fi

echo ""
if [ "$SKIP_E2E" = "1" ]; then
  echo "== TUTTE LE VERIFICHE PASSATE (e2e saltato) =="
else
  echo "== E2E webapp (richiede engine) =="
  echo "   Esegui separatamente: bash scripts/test-webapp.sh"
fi
echo "verify-all.sh: OK"
