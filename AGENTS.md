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

- Branch from `main`; branch naming convention: `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>`. PR titles must be Conventional Commits (`lint.yml` `pr-title` job) — with squash-merge the PR title becomes the commit on `main`. Release changelogs are generated from them via `cliff.toml`, so an invented type silently disappears from the changelog.
- Reviewers per area are assigned in `.github/CODEOWNERS`; high-risk areas (`shared-core-rust/`, `shared-ui-ts/`, `mobile/gen/`, `scripts/guard-security-2026.sh`, `Cargo.toml`/`deny.toml`) need a maintainer.
- CI also gates `scripts/*.sh` with shellcheck (severity warning — tutti gli script sono puliti), spelling with typos, workflow security with zizmor/actionlint, and dependencies with cargo-deny + rustsec. Run `shellcheck scripts/*.sh` when editing scripts.
- Pre-commit hooks (`.pre-commit-config.yaml`, `scripts/pre-commit.sh`): `cargo fmt --check`, shellcheck, pairing-codes contract, `tsc --noEmit` per ogni frontend, typos. Installare con `pre-commit install`.
- Dependabot (`.github/dependabot.yml`): bump settimanale automatico per Cargo (tutti i crate) e npm (ogni sottoprogetto frontend). Le dipendenze di sicurezza (rustls, aws-lc-rs, pq-crypto, x25519-dalek) sono in ignore: vanno bumpate solo dopo verifica del guard e dei test.
- Dependency audit config is split: `deny.toml` for cargo-deny (no ignores today) and `.cargo/audit.toml` for cargo-audit (only *unmaintained* transitives with a rationale). Never add a vulnerability to either — upgrade the crate or justify it in a dedicated PR.
- Codeowners (`.github/CODEOWNERS`): revisori per area; le aree a rischio (crittografia, supply-chain, sicurezza) richiedono un maintainer.

## Convenzioni di progetto

- Lingua: documentazione, commenti e stringhe d'errore rivolte all'utente in **italiano**; identificatori, nomi di branch e messaggi di commit in **inglese**.
- Dipendenze: preferisci la libreria standard; ogni nuova dipendenza passa da `cargo-deny` e dal review della supply-chain — mai aggiunta "per comodità".
- Commit: piccoli, un solo intento; **rebase** invece di merge dal branch remoto; niente `git push --force` su branch condivisi; niente segreti/`.env`/credenziali nel diff.
- `Cargo.lock` non si edita a mano: `cargo add` / `cargo update`.

## UI / front-end

- Design system condiviso: `shared-ui-ts/src/design-tokens.css` (token CSS `--nfc-*` e componenti base: `nfc-card`, `nfc-btn`, `nfc-badge`, `nfc-input`, `nfc-toast`; componenti UX: `nfc-spinner`, `nfc-empty-state`, `nfc-alert`, `nfc-skeleton`, `nfc-skeleton-text`, `nfc-fade-in`). `mobile/` lo importa da `shared-ui-ts`; `web/` e `browser-extension/` li replicano localmente (nessuna delle tre front-end importa `shared-ui-ts` per decisione architetturale).
- Colori: dark mode, accent `#4c8dff`, stati ok/warn/err con varianti bg/border. Usa sempre le variabili `--nfc-*`, mai hardcode.
- Componenti base: `nfc-btn` / `nfc-btn--primary` / `nfc-btn--ghost`, `nfc-card` / `nfc-card--raised`, `nfc-badge` / `--ok/--warn/--err`, `nfc-input`, `nfc-toast` (fixed in basso, auto-dismiss).
- Componenti UX: `nfc-spinner` (caricamento), `nfc-empty-state` (stato vuoto con CTA), `nfc-alert` (messaggio errore/avviso con azione), `nfc-skeleton` / `nfc-skeleton-text` (placeholder caricamento), `nfc-fade-in` (transizione ingresso).
- Stati UI: `idle` / `scanning` / `valid` / `expired` / `invalid` / `error`. Il frame dello scanner cambia colore (verde/rosso) con animazioni; non usare solo testo per comunicare lo stato.
- Webapp PWA: stato vuoto iniziale con istruzioni, skeleton durante caricamento WASM, scanner con overlay (reticolo, angoli, linea di scansione animata `scanMove`), annunci screen reader (`nfc-sr-only` + `aria-live="polite"`), toast di conferma, recupero guidato dagli errori (auto-focus sul campo manuale), service worker network-first, manifest senza shortcut inesistenti (scanner-only).
- Mobile Tauri: onboarding prima apertura, stati vuoto vs sessione attiva, feedback aptico differenziato (`Vibration API`: light/medium/heavy/success/error), annunci screen reader, toast, chip di stato carta, log sessione con timestamp.
- Extension: popup allineato ai token `--nfc-*`, badge di stato, toast, lista origini autorizzate, stati vuoto per log e origini, annunci screen reader.
- Tutti i front-end usano `tsc --noEmit` come lint; ogni modifica UI deve passare `tsc --noEmit` nel rispettivo progetto.
- Ogni frontend ha script npm: `npm run lint` (eslint + tsc), `npm run format` (prettier --write), `npm run format:check` (prettier --check).
- Test accessibilità: `web/tests/a11y.spec.mjs` (axe-core), eseguire contro l'engine in ascolto: `NFC_BASE=https://localhost:8443 npx playwright test tests/a11y.spec.mjs`.
- **Tailwind CSS** (utility-first, sovrapposto al design system): installato su web, mobile, browser-extension, shared-ui-ts. Config in `tailwind.config.js` + `postcss.config.js` per progetto. I colori usano le variabili `--nfc-*` (es. `bg-nfc-accent`, `text-nfc-fg`, `border-nfc-line`). `web/` e `mobile/` usano Vite (PostCSS automatico); `browser-extension/` e `shared-ui-ts/` usano `npm run build:css` (`npx tailwindcss -i input.css -o output.css`). Le classi custom (`nfc-card`, `nfc-btn`, ecc.) coesistono con le utility Tailwind.

## UX — principi applicati

- Nessuno stato comunica solo con testo: ogni stato ha colore, icona e (quando rilevante) annuncio screen reader.
- Ogni errore ha un'azione di recupero visibile (pulsante "riprova", auto-focus, rigenera QR).
- Feedback aptico differenziato per successo/errore/avviso sul mobile.
- Transizioni animate (`nfc-fade-in`) tra stati invece di apparizioni improvvise.
- Stati vuoto con CTA esplicito, mai pagine bianche.
- Coerenza cross-platform: stessi token, stessi nomi di componente, stessi stati su web/mobile/extension.

## Gotchas

- Workspace lints forbid `unsafe_code` and enable clippy pedantic; keep both green, including the WASM glue path.
- `nfc-core` gates `mdns`/`net` behind feature `net`: they must not be enabled/imported for wasm32 (mio/socket2 don't compile there).
- Desktop TLS must stay TLS 1.3-only: keep `axum-server` on `tls-rustls-no-provider` (the provider is chosen in `local_tls.rs`) and never re-enable its `tls-rustls` feature, which pulls `rustls/tls12`. PEM parsing lives in `rustls-pki-types` (`PemObject`); `rustls-pemfile` is archived and must not come back.
- `guard-security-2026.sh` greps exact strings that no compiler protects: TLS13-only clauses in `local_tls.rs`/`tls_pin.rs`, `aws_lc_rs` + `prefer-post-quantum` in both Cargo.toml, SHA-256 + constant-time + 0600 in `local_auth.rs`, close code 4406, loopback-only bind of the plaintext 8080 channel (`plain_bind_addr`/`is_loopback` in `ws_server.rs`), MIME `application/wasm` + CSP `wasm-unsafe-eval`, extension `requireHttps: true` + hello-token flow, `parsePairingQr` in the webapp, and vpcd-stub installers. Renaming/removing any of these fails the guard even when everything compiles.
- The webapp must validate QR/APDU through the WASM core (`parse_pairing_qr`, `validate_apdu`); a JS-side check is a regression. `web/tests/webapp.spec.mjs` also asserts it stays scanner-only (no tabs/console/consent surfaces).
- `mobile/gen/{android,ios}` holds the hand-written native bridges (`NfcIsoDepHandler.kt`, `NfcBridge.swift`); it is tracked on purpose — treat it as source, never regenerate or clean over it. Integration into the generated native projects is documented in `mobile/gen/README.md`.
- `nfc.local` resolution trap: `getent hosts nfc.local` → `172.0.0.1` means systemd-resolved is intercepting; use `scripts/with-nfc-local.sh <cmd>` (rootless mount namespace) or the `https://localhost:8443` fallback. Tests use Chromium `--host-resolver-rules` + `ignoreHTTPSErrors`, not root.
- Systemd user units hardcode install-time paths: after moving the repo, re-run `scripts/install-engine-linux.sh` (and/or `scripts/install-vpcd-linux.sh`) — `nfc-engine.service` otherwise crash-loops with `203/EXEC`. `scripts/start-all.sh` warns when the unit points to a missing binary.
- Generated but **tracked** (regenerate, never hand-edit): `web/src/wasm/` (wasm-bindgen glue) and `desktop/src-tauri/gen/schemas/`, `mobile/src-tauri/gen/schemas/` (Tauri build output). `Cargo.lock` is also never hand-edited — change dependencies via `cargo add`/`cargo update`. `.gitignore` lists their parent dirs, yet the committed files still appear in `git status` after a build. Truly ignored output: `target/`, `web/dist/`, `desktop/dist/`, `mobile/dist/`, `browser-extension/dist/`, `browser-extension/dist-tmp/`, `.logs/`, `.run/`.
