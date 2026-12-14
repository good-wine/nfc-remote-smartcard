// UI mobile: SOLO scanner QR + lettura NFC.
// La scansione avvia la sessione E2EE col desktop (plugin Rust). La carta
// viene letta dal bridge nativo (Kotlin/Swift) quando il desktop invia una
// `ApduRequest`; gli eventi del bridge aggiornano lo stato carta qui sotto.
// UX: onboarding, stati vuoto, annunci screen reader, recupero guidato,
// feedback aptico differenziato, transizioni tra stati.
import { listen } from "@tauri-apps/api/event";
import { applyI18n, detectLang, t } from "../../shared-ui-ts/src/i18n.js";
import { describePairingError } from "../../shared-ui-ts/src/pairing-errors.js";
import { scanAndPair } from "./lib/secure-channel";
import "../../shared-ui-ts/src/design-tokens.css";
import "./style.css";

const lang = detectLang();
applyI18n(lang);

/** Elementi DOM. */
const btn = document.getElementById("scan") as HTMLButtonElement;
const hint = document.getElementById("hint")!;
const statusEl = document.getElementById("status")!;
const cardEl = document.getElementById("card")!;
const cardText = document.getElementById("card-text")!;
const atrEl = document.getElementById("card-atr")!;
const logEl = document.getElementById("log")!;
const toastEl = document.getElementById("toast")!;
const onboarding = document.getElementById("onboarding")!;
const onboardScanBtn = document.getElementById("onboard-scan") as HTMLButtonElement;
const emptySession = document.getElementById("empty-session")!;

/** Stato. */
let cardPresent = false;
let readingTimer: ReturnType<typeof setTimeout> | undefined;
let sessionActive = false;

/** Aggiunge una riga al log della sessione. */
function log(msg: string, kind: "info" | "ok" | "err" = "info"): void {
  const line = document.createElement("div");
  const ts = new Date().toLocaleTimeString("it-IT", { hour12: false });
  line.textContent = `[${ts}] ${msg}`;
  line.style.color =
    kind === "ok" ? "var(--nfc-ok)" : kind === "err" ? "var(--nfc-err)" : "var(--nfc-fg-muted)";
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

/** Mostra un toast temporaneo. */
function toast(msg: string, kind: "ok" | "err" | "warn" = "ok", ms = 2500): void {
  toastEl.textContent = msg;
  toastEl.className = `nfc-toast nfc-toast--${kind} nfc-toast--visible`;
  void toastEl.offsetHeight;
  window.clearTimeout((toastEl as any)._t);
  (toastEl as any)._t = window.setTimeout(() => {
    toastEl.classList.remove("nfc-toast--visible");
  }, ms);
}

/** Feedback aptico differenziato per tipo di evento. */
function haptic(kind: "light" | "medium" | "heavy" | "success" | "error" = "light"): void {
  try {
    if (typeof (navigator as any).vibrate === "function") {
      const pattern: number[] =
        kind === "success" ? [10, 30, 10]
          : kind === "error" ? [40, 40, 40]
          : kind === "medium" ? [10, 30, 10]
          : kind === "heavy" ? [20, 40, 20]
          : [10];
      (navigator as any).vibrate(pattern);
    }
  } catch {
    /* haptics non supportati: ignorare */
  }
}

/** Annuncia un cambiamento di stato agli screen reader. */
function announce(msg: string): void {
  const live = document.createElement("div");
  live.className = "nfc-sr-only";
  live.setAttribute("aria-live", "polite");
  live.textContent = msg;
  document.body.appendChild(live);
  window.setTimeout(() => document.body.removeChild(live), 1000);
}

/** Mostra/nasconde onboarding. */
function showOnboarding(show: boolean): void {
  onboarding.hidden = !show;
  if (!show && emptySession.hidden === false) emptySession.hidden = true;
}

/** Mostra/nasconde stato vuoto (nessuna sessione). */
function showEmptySession(show: boolean): void {
  emptySession.hidden = !show;
  if (show) onboarding.hidden = true;
}

/** Passa l'app in stato "sessione attiva". */
function activateSession(): void {
  sessionActive = true;
  showOnboarding(false);
  showEmptySession(false);
  btn.textContent = t("btn.newSession", lang);
  hint.textContent = t("mobile.holdCard", lang);
  announce("Sessione associata. Avvicina la carta NFC al telefono per leggere.");
}

/** Stato visivo della sessione: testo + chip colorato (`data-state`). */
function setStatus(text: string, state: "idle" | "scanning" | "ok" | "error"): void {
  statusEl.textContent = text;
  statusEl.dataset["state"] = state;
  announce(`${text}`);
  log(`[sessione] ${text}`, state === "error" ? "err" : "info");
}

/** Stato carta: `none` | `reading` | `inserted` | `ok`. */
function setCard(state: "none" | "reading" | "inserted" | "ok", atrHex?: string): void {
  if (state === "inserted" || state === "ok") {
    cardPresent = true;
    cardText.textContent = t(state === "ok" ? "card.ok" : "card.inserted", lang);
    atrEl.textContent = atrHex ?? "";
    atrEl.hidden = !atrHex;
    cardEl.dataset["state"] = state;
    if (state === "ok") {
      toast("Carta pronta — APDU dal desktop", "ok", 2000);
      haptic("success");
    } else {
      haptic("light");
    }
  } else if (state === "reading") {
    cardText.textContent = t("card.reading", lang);
    cardEl.dataset["state"] = "reading";
    haptic("light");
  } else {
    cardPresent = false;
    cardText.textContent = t("card.none", lang);
    cardEl.dataset["state"] = "none";
    atrEl.hidden = true;
    atrEl.textContent = "";
  }
}

/** Lampeggio "lettura in corso" su richiesta APDU, poi stato reale della carta. */
function blinkReading(): void {
  setCard("reading");
  window.clearTimeout(readingTimer);
  readingTimer = window.setTimeout(() => {
    setCard(cardPresent ? "inserted" : "none");
  }, 1200);
}

btn.onclick = async () => {
  if (!sessionActive) {
    // Prima associazione: avvia scansione QR
    try {
      setStatus(t("status.scanning", lang), "scanning");
      btn.dataset["scanning"] = "true";
      haptic("light");
      await scanAndPair();
      btn.dataset["scanning"] = "false";
      activateSession();
      setStatus(t("status.session", lang), "ok");
      toast("Sessione E2EE avviata", "ok", 3000);
      announce("Sessione avviata. Inquadra un nuovo QR per associare di nuovo.");
    } catch (e) {
      btn.dataset["scanning"] = "false";
      haptic("error");
      const testo = describePairingError(e, lang);
      setStatus(`${t("status.error", lang)}: ${testo}`, "error");
      toast(`${t("status.error", lang)}: ${testo}`, "err", 6000);
      announce(`Errore: ${testo}`);
      showEmptySession(true);
    }
    return;
  }

  // Sessione già attiva: nuova scansione o stato carta
  try {
    setStatus(t("status.scanning", lang), "scanning");
    btn.dataset["scanning"] = "true";
    haptic("light");
    await scanAndPair();
    btn.dataset["scanning"] = "false";
    setStatus(t("status.session", lang), "ok");
    toast("Sessione rinnovata", "ok", 2500);
    announce("Sessione rinnovata.");
  } catch (e) {
    btn.dataset["scanning"] = "false";
    haptic("error");
    const testo = describePairingError(e, lang);
    setStatus(`${t("status.error", lang)}: ${testo}`, "error");
    toast(`${t("status.error", lang)}: ${testo}`, "err", 6000);
    announce(`Errore: ${testo}`);
    showEmptySession(true);
  }
};

// Eventi nativi: nessuna APDU in chiaro qui, solo feedback di stato.
async function main(): Promise<void> {
  // Onboarding: primo avvio, mostra schermata di benvenuto
  showOnboarding(true);
  showEmptySession(true);

  onboardScanBtn.onclick = async () => {
    showOnboarding(false);
    try {
      setStatus(t("status.scanning", lang), "scanning");
      btn.dataset["scanning"] = "true";
      haptic("light");
      await scanAndPair();
      btn.dataset["scanning"] = "false";
      activateSession();
      setStatus(t("status.session", lang), "ok");
      toast("Sessione E2EE avviata", "ok", 3000);
      announce("Sessione avviata. Avvicina la carta NFC al telefono.");
    } catch (e) {
      btn.dataset["scanning"] = "false";
      haptic("error");
      const testo = describePairingError(e, lang);
      setStatus(`${t("status.error", lang)}: ${testo}`, "error");
      toast(`${t("status.error", lang)}: ${testo}`, "err", 6000);
      announce(`Errore: ${testo}`);
      showEmptySession(true);
    }
  };

  // Richiesta APDU dal desktop: il bridge nativo la inoltra alla carta e risponde.
  await listen<{ request_id: string; apdu_hex: string }>("mobile-apdu-request", () => {
    blinkReading();
    log("Richiesta APDU dal desktop — lettura carta in corso", "info");
    announce("Lettura carta in corso");
  });
  // Stato carta segnalato dal bridge nativo (Kotlin/Swift).
  await listen<{ status: string; atr_hex?: string | null }>("nfc-card-status", (e) => {
    if (e.payload.status === "inserted") setCard("inserted", e.payload.atr_hex ?? undefined);
    else if (e.payload.status === "ok") setCard("ok", e.payload.atr_hex ?? undefined);
    else setCard("none");
  });
  log("App pronta. Inquadra il QR del desktop per associare.", "info");
}

void main();