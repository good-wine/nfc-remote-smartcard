// Webapp NFC Remote 2026 — SOLO scanner del QR di pairing del desktop.
// - Il QR lo genera l'app desktop (tray) e lì avviene l'approvazione: la
//   webapp scansiona e basta.
// - Core Rust in WASM (`wasm-bindgen`, asset servito dallo stesso engine,
//   **niente CDN**): parsing/validazione del QR di pairing con la **stessa**
//   validazione dell'app nativa.
// - Fotocamera (getUserMedia + jsQR) per inquadrare il QR della tray; il testo
//   passa sempre dal core WASM prima di essere mostrato.
// UX: stato dell'arte — stato vuoto iniziale, skeleton loading, annunci
//   screen reader, recupero guidato dagli errori, transizioni tra stati,
//   PWA installabile.
import "./style.css";

import init, {
  parse_pairing_qr,
  validate_apdu,
} from "./wasm/nfc_core_wasm.js";
import { QrScanner } from "./scanner.js";

/** Esposto per i test Playwright: il core WASM è una dipendenza del flusso
 * (parse/validate), non un ornamento. */
declare global {
  interface Window {
    nfcCore: {
      ready: Promise<void>;
      parsePairingQr(text: string): string;
      validateApdu(hex: string): string;
    };
  }
}

// ---------------------------------------------------------------------------
// DOM
// ---------------------------------------------------------------------------

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`elemento #${id} mancante in index.html`);
  return el as T;
};

const netBadge = $<HTMLElement>("net-badge");
const netSpinner = $<HTMLElement>("net-spinner");
const installBtn = $<HTMLButtonElement>("install");
const scanVideo = $<HTMLVideoElement>("scan-video");
const scanStartBtn = $<HTMLButtonElement>("scan-start");
const scanStopBtn = $<HTMLButtonElement>("scan-stop");
const scanManual = $<HTMLTextAreaElement>("scan-manual");
const scanAnalyseBtn = $<HTMLButtonElement>("scan-analyse");
const scanResult = $<HTMLElement>("scan-result");
const scanFrame = $<HTMLElement>("scan-frame");
const scanLine = $<HTMLElement>("scan-line");
const offlineBanner = $<HTMLElement>("offline-banner");
const retryBtn = $<HTMLButtonElement>("retry");
const toastEl = $<HTMLElement>("toast");
const emptyState = $<HTMLElement>("empty-state");
const scannerCard = $<HTMLElement>("scanner-card");
const emptyScanBtn = $<HTMLButtonElement>("empty-scan");
const scanAlert = $<HTMLElement>("scan-alert");
const scanAlertTitle = $<HTMLElement>("scan-alert-title");
const scanAlertMsg = $<HTMLElement>("scan-alert-msg");
const scanNext = $<HTMLElement>("scan-next");

// ---------------------------------------------------------------------------
// Stato
// ---------------------------------------------------------------------------

type ScanState = "idle" | "scanning" | "valid" | "expired" | "invalid" | "error";

let scanner: QrScanner | null = null;
let installedPrompt: BeforeInstallPromptEvent | null = null;
let currentState: ScanState = "idle";
let autoStopTimer: ReturnType<typeof setTimeout> | null = null;
let installDismissed = sessionStorage.getItem("nfc-install-dismissed") === "1";
let coreLoaded = false;

// ---------------------------------------------------------------------------
// Core WASM
// ---------------------------------------------------------------------------

async function loadCore(): Promise<void> {
  await init();
  coreLoaded = true;
  window.nfcCore = {
    ready: Promise.resolve(),
    parsePairingQr: (text: string) =>
      parse_pairing_qr(text, BigInt(Math.floor(Date.now() / 1000))),
    validateApdu: (hex: string) => validate_apdu(hex),
  };
}

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------

function toast(msg: string, kind: "ok" | "err" | "warn" = "ok", ms = 2500): void {
  toastEl.textContent = msg;
  toastEl.className = `nfc-toast nfc-toast--${kind} nfc-toast--visible`;
  void toastEl.offsetHeight;
  window.clearTimeout((toastEl as any)._t);
  (toastEl as any)._t = window.setTimeout(() => {
    toastEl.classList.remove("nfc-toast--visible");
  }, ms);
}

// ---------------------------------------------------------------------------
// UI: vista vuota vs scanner
// ---------------------------------------------------------------------------

function showEmptyState(): void {
  emptyState.hidden = false;
  scannerCard.hidden = true;
  scanAlert.hidden = true;
  scanResult.hidden = true;
  scanNext.hidden = true;
  currentState = "idle";
}

function showScanner(): void {
  emptyState.hidden = true;
  scannerCard.hidden = false;
}

// ---------------------------------------------------------------------------
// UI: stati scansione
// ---------------------------------------------------------------------------

function setScanState(state: ScanState): void {
  if (currentState === state) return;
  currentState = state;

  scanFrame.classList.remove(
    "scan-frame--valid",
    "scan-frame--err",
    "scan-frame--idle"
  );
  scanLine.classList.remove("scan-line--ok", "scan-line--err");

  scanResult.hidden = true;
  scanAlert.hidden = true;
  scanNext.hidden = true;

  switch (state) {
    case "idle":
      scanFrame.classList.add("scan-frame--idle");
      scanStartBtn.hidden = false;
      scanStartBtn.disabled = false;
      scanStartBtn.dataset["scanning"] = "false";
      scanStopBtn.hidden = true;
      scanVideo.hidden = true;
      scanManual.disabled = false;
      scanAnalyseBtn.disabled = false;
      break;
    case "scanning":
      scanStartBtn.hidden = true;
      scanStopBtn.hidden = false;
      scanVideo.hidden = false;
      scanManual.disabled = true;
      scanAnalyseBtn.disabled = true;
      break;
    case "valid":
      scanFrame.classList.add("scan-frame--valid");
      scanLine.classList.add("scan-line--ok");
      scanStartBtn.hidden = false;
      scanStartBtn.disabled = false;
      scanStartBtn.dataset["scanning"] = "false";
      scanStopBtn.hidden = true;
      scanVideo.hidden = true;
      scanNext.hidden = false;
      autoStopTimer = window.setTimeout(() => {
        if (scanner) scanner.stop();
        showEmptyState();
      }, 5000);
      break;
    case "expired":
      scanFrame.classList.add("scan-frame--err");
      scanLine.classList.add("scan-line--err");
      scanStartBtn.hidden = false;
      scanStartBtn.disabled = false;
      scanStartBtn.dataset["scanning"] = "false";
      scanStopBtn.hidden = true;
      scanVideo.hidden = true;
      scanNext.hidden = true;
      break;
    case "invalid":
      scanFrame.classList.add("scan-frame--err");
      scanLine.classList.add("scan-line--err");
      scanStartBtn.hidden = false;
      scanStartBtn.disabled = false;
      scanStartBtn.dataset["scanning"] = "false";
      scanStopBtn.hidden = true;
      scanVideo.hidden = true;
      break;
    case "error":
      scanStartBtn.hidden = false;
      scanStartBtn.disabled = false;
      scanStartBtn.dataset["scanning"] = "false";
      scanStopBtn.hidden = true;
      scanVideo.hidden = true;
      break;
  }
}

function showScanError(title: string, msg: string, kind: "err" | "warn" = "err"): void {
  scanAlert.hidden = false;
  scanAlert.className = `nfc-alert nfc-alert--${kind}`;
  scanAlertTitle.textContent = title;
  scanAlertMsg.textContent = msg;
  scanAlert.setAttribute("aria-live", "polite");
  // Annuncio per screen reader
  const announce = document.createElement("div");
  announce.className = "nfc-sr-only";
  announce.textContent = `${title}: ${msg}`;
  document.body.appendChild(announce);
  window.setTimeout(() => document.body.removeChild(announce), 1000);
  toast(title, kind === "err" ? "err" : "warn", 4000);
}

function showScanResult(parsed: string): void {
  const info = JSON.parse(parsed) as {
    v: number;
    ip: string;
    port: number;
    host: string | null;
    tls_port: number | null;
    has_tls_pin: boolean;
    pq: number;
    wants_pq: boolean;
    expiry: { kind: string; secs: number | null };
    qr_len: number;
    exp_unix?: number | null;
  };
  scanAlert.hidden = true;
  const rows: Array<[string, string]> = [
    ["versione QR", `v${info.v}`],
    ["protocollo", info.wants_pq ? "ibrido X25519 + ML-KEM-768" : "classico X25519"],
    ["host", info.host ?? info.ip],
    ["porta canale", info.tls_port ? String(info.tls_port) : String(info.port)],
    ["pin TLS", info.has_tls_pin ? "sì (SHA-256 foglia)" : "no"],
    [
      "scadenza",
      info.expiry.kind === "expired"
        ? "SCADUTO"
        : info.expiry.kind === "valid"
          ? `valido (${info.expiry.secs}s)`
          : "non indicata",
    ],
  ];
  scanResult.replaceChildren(
    ...[...rows.flatMap(([k, v]) => {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      return [dt, dd];
    })],
  );
  scanResult.hidden = false;
  // Annuncio screen reader per risultato
  const announce = document.createElement("div");
  announce.className = "nfc-sr-only";
  announce.textContent = `QR valido: versione ${info.v}, protocollo ${info.wants_pq ? "ibrido post-quantum" : "classico"}, host ${info.host ?? info.ip}`;
  document.body.appendChild(announce);
  window.setTimeout(() => document.body.removeChild(announce), 1000);
}

function analyseQrText(text: string): void {
  const t = text.trim();
  if (!t) return;
  if (!coreLoaded) {
    showScanError("Core non caricato", "Il core WASM non è ancora pronto. Riprova tra un attimo.", "warn");
    return;
  }
  try {
    const parsed = window.nfcCore.parsePairingQr(t);
    const info = JSON.parse(parsed);
    if (info.expiry?.kind === "expired") {
      setScanState("expired");
      showScanError("QR scaduto", "Rigenera il QR dalla tray del desktop.", "err");
    } else {
      setScanState("valid");
      showScanResult(parsed);
      toast("QR valido — associa sul desktop", "ok", 3500);
      // Beacon informativo verso il desktop (best-effort, silenzioso)
      void fetch("/v1/scan", { method: "POST", keepalive: true }).catch(() => undefined);
    }
  } catch (e) {
    setScanState("invalid");
    scanResult.hidden = true;
    showScanError("QR non valido", errMsg(e), "err");
    // Auto-focus sul campo manuale per facilitare il recupero
    scanManual.focus();
  }
}

/** Nome dell'errore DOM (permesso, camera assente…) con la causa reale. */
function fotocameraHint(e: unknown): string {
  const nome = e instanceof DOMException ? e.name : "";
  switch (nome) {
    case "NotAllowedError":
      return "autorizzazione negata. Su Firefox mobile installa la CA locale sul telefono, autorizza la fotocamera e riprova";
    case "NotFoundError":
      return "nessuna fotocamera trovata su questo dispositivo";
    case "NotReadableError":
      return "fotocamera già usata da un'altra app: chiudila e riprova";
    case "NotSupportedError":
    case "OverconstrainedError":
      return "la fotocamera non supporta la risoluzione richiesta";
    default:
      return errMsg(e);
  }
}

function errMsg(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

scanStartBtn.addEventListener("click", async () => {
  if (autoStopTimer) {
    window.clearTimeout(autoStopTimer);
    autoStopTimer = null;
  }
  showScanner();
  setScanState("scanning");
  scanAlert.hidden = true;
  try {
    scanner = new QrScanner(scanVideo);
    await scanner.start((text) => {
      analyseQrText(text);
      return "stop";
    });
  } catch (e) {
    setScanState("error");
    showScanError(
      "Fotocamera non disponibile",
      `${fotocameraHint(e)}. In alternativa: incolla il testo qui sotto.`,
      "err"
    );
    toast("Fotocamera non disponibile", "err", 4000);
  }
});

scanStopBtn.addEventListener("click", () => {
  scanner?.stop();
  showEmptyState();
});

scanAnalyseBtn.addEventListener("click", () => {
  showScanner();
  analyseQrText(scanManual.value);
});

// Pulsante stato vuoto: avvia direttamente lo scanner
emptyScanBtn.addEventListener("click", () => {
  showScanner();
  scanStartBtn.click();
});

// ---------------------------------------------------------------------------
// Stato engine (solo l'indicatore di raggiungibilità)
// ---------------------------------------------------------------------------

interface EngineStatus {
  ok: boolean;
}

async function refreshStatus(): Promise<void> {
  netSpinner.hidden = false;
  try {
    const res = await fetch("/v1/status", { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const s = (await res.json()) as EngineStatus;
    if (!s.ok) throw new Error("engine non ok");
    netBadge.dataset["state"] = "online";
    netBadge.textContent = "online";
    offlineBanner.hidden = true;
    toast("Engine connesso", "ok", 2000);
  } catch {
    netBadge.dataset["state"] = "offline";
    netBadge.textContent = "offline";
    offlineBanner.hidden = false;
  } finally {
    netSpinner.hidden = true;
  }
}

// ---------------------------------------------------------------------------
// PWA: install prompt + service worker aggiornamento
// ---------------------------------------------------------------------------

async function setupPwa(): Promise<void> {
  // Install prompt — mostra solo se non già dismesso in questa sessione
  window.addEventListener("beforeinstallprompt", (e) => {
    const prompt = e as BeforeInstallPromptEvent;
    prompt.preventDefault();
    if (installDismissed) return;
    installedPrompt = prompt;
    installBtn.hidden = false;
  });
  installBtn.addEventListener("click", async () => {
    await installedPrompt?.prompt();
    installedPrompt = null;
    installBtn.hidden = true;
    sessionStorage.setItem("nfc-install-dismissed", "1");
    toast("App installata", "ok", 2500);
  });

  // Service worker: solo su HTTPS (nfc.local). In dev (vite) non cacheare.
  if ("serviceWorker" in navigator && location.protocol === "https:") {
    const reg = await navigator.serviceWorker.register("/sw.js").catch(() => undefined);
    if (reg) {
      navigator.serviceWorker.addEventListener("controllerchange", () => {
        if (!sessionStorage.getItem("nfc-sw-reloaded")) {
          sessionStorage.setItem("nfc-sw-reloaded", "1");
          location.reload();
        }
      });
      reg.addEventListener("updatefound", () => {
        const installingWorker = reg.installing;
        if (!installingWorker) return;
        installingWorker.addEventListener("statechange", () => {
          if (
            installingWorker.state === "installed" &&
            navigator.serviceWorker.controller
          ) {
            toast("Nuova versione disponibile — ricarica la pagina", "warn", 5000);
          }
        });
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Avvio
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  document.getElementById("build-meta")!.textContent = `NFC Remote · build ${__BUILD_TS__}`;
  setupPwa();

  // Stato iniziale: mostra empty state finché l'utente non interagisce
  showEmptyState();

  try {
    await loadCore();
  } catch (e) {
    showScanError(
      "Core WASM non caricato",
      `Impossibile validare i QR (${errMsg(e)}).`,
      "err"
    );
    toast("Core WASM non caricato", "err", 6000);
  }

  retryBtn.addEventListener("click", () => void refreshStatus());

  try {
    await refreshStatus();
  } catch {
    /* il banner offline sta già correggendo lo stato */
  }
  window.setInterval(() => void refreshStatus(), 5000);
}

void main();