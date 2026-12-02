# AGENTS.md

NFC Remote Smartcard — open-core monorepo: a smartphone acts as a remote NFC smartcard reader for the PC. Docs, code comments and user-facing error strings are Italian; keep that convention when editing. Design rationale lives in `docs/` (`ARCHITECTURE.md`, `THREAT-MODEL.md`); the contracts are `docs/API_SPEC.md`, `docs/SECURITY.md` §7 and `docs/LOCAL-DOMAIN.md`.

## Architecture

- Rust workspace (`Cargo.toml`): `nfc-core` (`shared-core-rust/` — PQ crypto, wire protocol, QRv2 pairing, mDNS), `nfc-desktop` (`desktop/src-tauri/` — tray engine, WS/HTTPS server, vpcd adapter), `nfc-mobile` (`mobile/src-tauri/` — E2EE client + native NFC bridge), `nfc-core-wasm` (`shared-core-wasm/` — QR/APDU validation for the browser). `fuzz/` is a separate nightly-only crate, excluded from the workspace and from PR CI; it runs weekly in `.github/workflows/fuzz.yml`.
- Engine binary: `nfc-desktop` (tray) / `nfc-desktop --daemon` (headless — what tests and CI use). Flags: `--setup-local-domain`, `--rotate-ca` (`main.rs`). Ports: plain HTTP 8080 loopback-only, HTTPS/WSS 8443 on `nfc.local` + subdomains, vpcd-stub 127.0.0.1:35963. State/PKI under XDG `~/.config/nfc-remote/` (override `NFC_REMOTE_HOME`). The engine serves `web/dist` at `/app` (`/` is a JSON services landing; a 503 page explains how to build it — override with `NFC_WEB_DIST`).
- `desktop/` has its own Vite UI (`desktop/dist`, Tauri `frontendDist`), separate from the `web/dist` webapp the engine serves at `/app`.
- Two local channels: mobile uses E2EE `/v1/mobile` (X25519+ML-KEM-768, cert pinned from QR); the extension uses JSON `/v1/extension` with a per-client token + explicit tray consent (close `4406` on refusal; a revoked token never silently re-consents). The webapp is scanner-only (posts the `/v1/scan` beacon) and never opens `/v1/extension`.
- `shared-ui-ts` is imported by relative path from `mobile/src` (depth varies), not as a package. `browser-extension` mirrors i18n/types by hand (`src/shared/i18n.ts`). `web/` does not import `shared-ui-ts`.
- Pairing error codes are a hand-written Rust↔TS contract: `mobile/src-tauri/src/lib.rs` (`pub mod code`) ↔ `shared-ui-ts/src/i18n.ts` + `pairing-errors.ts`. Check with `node scripts/check-pairing-codes.mjs`.
- `vpcd-stub` is a repo-owned binary (`desktop/src-tauri/src/bin/vpcd-stub.rs`), not vsmartcard; installers must not reintroduce a vsmartcard dependency (guard-enforced).

## Commands

Rust — CI is authoritative (`.github/workflows/ci.yml`); toolchain pinned to 1.100.1 in `rust-toolchain.toml` (workspace MSRV 1.92):
- `cargo fmt --all --check`
- `cargo test -p nfc-core --all-features --locked` — `cargo test -p nfc-desktop --all-features --locked` — `cargo test -p nfc-core-wasm --locked` (host tests of the wasm crate)
- `cargo clippy --workspace --all-features --locked -- -D warnings`
- Single test: `cargo test -p nfc-desktop --lib local_auth::tests`; integration tests live in `desktop/src-tauri/tests/` (e.g. `--test extension_auth`, `--test vpcd_stub_roundtrip`).
- Linux prereqs: `protobuf-compiler libpcsclite-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf` (`--all-features` enables `physical`, which needs libpcsclite).
- Prefer these targeted suites over `cargo test --workspace`: it also builds the mobile crate, whose full suite CI does not run (the guard only runs `nfc-mobile`'s `tls_pin` lib test). `mobile/` CI builds only the TS/Vite frontend, never the native app — changes to `mobile/gen/` need a local Android/Xcode build.

Security guard (grep-enforced cross-crate invariants + targeted tests): `bash scripts/guard-security-2026.sh`. `SKIP_CLIPPY=1` skips the heavy lint step (CI runs clippy separately first). Never "fix" a guard failure by relaxing the guard: change the invariant and the guard in the same PR.

Frontend (each subproject is its own npm project with its own `package-lock.json`; use npm inside each dir, CI uses `npm ci`):
- Web: `cd web && npm install && npm run build` = `build:wasm` + `tsc --noEmit` + Vite 8 (Node 26). One-time: `rustup target add wasm32-unknown-unknown` and `cargo install wasm-bindgen-cli --version 0.2.130 --locked` (must match `Cargo.lock`; CI pins 0.2.130). `web/src/wasm/` is generated glue — never edit by hand.
- Web E2E: `bash scripts/test-webapp.sh` starts `target/debug/nfc-desktop --daemon` (or reuses an engine already listening) and runs Playwright against it; it needs `cargo build -p nfc-desktop` and `web/dist`. Env: `NFC_CA`, `NFC_BASE`, `NFC_SKIP_NAMESPACE=1`; headless environments need `xvfb-run`. Without engine: `cd web && npm run build && node tests/wasm.core.spec.mjs`.
- Extension: `cd browser-extension && npm run build` must precede `npm run test:e2e` (Playwright loads `dist/` unpacked). `npm run lint` = `tsc --noEmit`; `npm run zip` packages the store bundle.
- Dev stack: `bash scripts/start-all.sh [--daemon]` (engine + vite on 1420), plus `start-all.sh stop|status`. `--daemon` deliberately avoids the `nfc-engine.service` systemd user unit so dev/tests don't disturb an installed service.
- Full build: `bash scripts/build-all.sh`; `NFC_SKIP_E2E=1` skips the e2e step.

## Workflow

- Branch from `main`; PR titles must be Conventional Commits (`lint.yml` `pr-title` job). Release changelogs are generated from them via `cliff.toml`, so an invented type silently disappears from the changelog.
- CI also gates `scripts/*.sh` with shellcheck (severity warning), spelling with typos, workflow security with zizmor/actionlint, and dependencies with cargo-deny + rustsec. Run `shellcheck scripts/*.sh` when editing scripts.
- Dependency audit config is split: `deny.toml` for cargo-deny (no ignores today) and `.cargo/audit.toml` for cargo-audit (only *unmaintained* transitives with a rationale). Never add a vulnerability to either — upgrade the crate or justify it in a dedicated PR.

## Gotchas

- Workspace lints forbid `unsafe_code` and enable clippy pedantic; keep both green, including the WASM glue path.
- `nfc-core` gates `mdns`/`net` behind feature `net`: they must not be enabled/imported for wasm32 (mio/socket2 don't compile there).
- Desktop TLS must stay TLS 1.3-only: keep `axum-server` on `tls-rustls-no-provider` (the provider is chosen in `local_tls.rs`) and never re-enable its `tls-rustls` feature, which pulls `rustls/tls12`. PEM parsing lives in `rustls-pki-types` (`PemObject`); `rustls-pemfile` is archived and must not come back.
- `guard-security-2026.sh` greps exact strings that no compiler protects: TLS13-only clauses in `local_tls.rs`/`tls_pin.rs`, `aws_lc_rs` + `prefer-post-quantum` in both Cargo.toml, SHA-256 + constant-time + 0600 in `local_auth.rs`, close code 4406, loopback-only bind of the plaintext 8080 channel (`plain_bind_addr`/`is_loopback` in `ws_server.rs`), MIME `application/wasm` + CSP `wasm-unsafe-eval`, extension `requireHttps: true` + hello-token flow, `parsePairingQr` in the webapp, and vpcd-stub installers. Renaming/removing any of these fails the guard even when everything compiles.
- The webapp must validate QR/APDU through the WASM core (`parse_pairing_qr`, `validate_apdu`); a JS-side check is a regression. `web/tests/webapp.spec.mjs` also asserts it stays scanner-only (no tabs/console/consent surfaces).
- `mobile/gen/{android,ios}` holds the hand-written native bridges (`NfcIsoDepHandler.kt`, `NfcBridge.swift`); it is tracked on purpose — treat it as source, never regenerate or clean over it. Integration into the generated native projects is documented in `mobile/gen/README.md`.
- `nfc.local` resolution trap: `getent hosts nfc.local` → `172.0.0.1` means systemd-resolved is intercepting; use `scripts/with-nfc-local.sh <cmd>` (rootless mount namespace) or the `https://localhost:8443` fallback. Tests use Chromium `--host-resolver-rules` + `ignoreHTTPSErrors`, not root.
- Systemd user units hardcode install-time paths: after moving the repo, re-run `scripts/install-engine-linux.sh` (and/or `scripts/install-vpcd-linux.sh`) — `nfc-engine.service` otherwise crash-loops with `203/EXEC`. `scripts/start-all.sh` warns when the unit points to a missing binary.
- Generated but **tracked** (regenerate, never hand-edit): `web/src/wasm/` (wasm-bindgen glue) and `desktop/src-tauri/gen/schemas/`, `mobile/src-tauri/gen/schemas/` (Tauri build output). `.gitignore` lists their parent dirs, yet the committed files still appear in `git status` after a build. Truly ignored output: `target/`, `web/dist/`, `desktop/dist/`, `mobile/dist/`, `browser-extension/dist/`, `browser-extension/dist-tmp/`, `.logs/`, `.run/`.
