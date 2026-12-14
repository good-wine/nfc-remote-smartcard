// Popup UI: stato engine/mobile, test APDU, gestione origini, pin HTTPS, log.
// Parla solo col Service Worker (chrome.runtime), mai diretto a localhost.
// UX: stati vuoto, annunci screen reader, recupero guidato, feedback immediato.
import { applyI18n, detectLang, t } from "../shared/i18n.js";

const lang = detectLang();
applyI18n(lang);
const connEl = document.getElementById("conn")!;
const cardEl = document.getElementById("card")!;
const outEl = document.getElementById("out")!;
const logEl = document.getElementById("log")!;
const logEmptyEl = document.getElementById("log-empty")!;
const originsEl = document.getElementById("origins")!;
const originsEmptyEl = document.getElementById("origins-empty")!;
const originInput = document.getElementById("origin") as HTMLInputElement;
const reqHttpsEl = document.getElementById("reqhttps") as HTMLInputElement;
const consentEl = document.getElementById("consent")!;
const toastEl = document.getElementById("toast")!;

function toast(msg: string, kind: "ok" | "err" | "warn" = "ok", ms = 2500): void {
  toastEl.textContent = msg;
  toastEl.className = `nfc-toast nfc-toast--${kind} nfc-toast--visible`;
  void toastEl.offsetHeight;
  window.clearTimeout((toastEl as any)._t);
  (toastEl as any)._t = window.setTimeout(() => {
    toastEl.classList.remove("nfc-toast--visible");
  }, ms);
}

/** Annuncia un cambiamento agli screen reader. */
function announce(msg: string): void {
  const live = document.createElement("div");
  live.className = "nfc-sr-only";
  live.setAttribute("aria-live", "polite");
  live.textContent = msg;
  document.body.appendChild(live);
  window.setTimeout(() => document.body.removeChild(live), 1000);
}

async function refresh(): Promise<void> {
  const st = (await chrome.runtime
    .sendMessage({ kind: "get-status" })
    .catch(() => null)) as {
    connected: boolean;
    lastStatus?: { type: string; status?: string };
    via?: string;
    authorized?: boolean;
    consentPending?: boolean;
  } | null;
  if (!st) {
    connEl.textContent = t("conn.swDown", lang);
    connEl.className = "nfc-badge nfc-badge--ko";
    announce("Service worker non raggiungibile");
    return;
  }
  const viaShort = st.via?.includes("nfc.local") ? "https" : st.via?.includes("127.0.0.1") ? "fallback" : "";
  connEl.textContent = st.connected ? `${t("conn.on", lang)} (${viaShort})` : t("conn.off", lang);
  connEl.className = `nfc-badge ${st.connected ? "nfc-badge--ok" : "nfc-badge--ko"}`;
  connEl.title = st.via ?? "";
  if (st.lastStatus?.type === "card_status") {
    cardEl.textContent = st.lastStatus.status ?? "?";
    announce(`Stato carta: ${st.lastStatus.status}`);
  }
  if (st.consentPending) {
    consentEl.textContent = t("consent.pending", lang);
    consentEl.className = "nfc-badge nfc-badge--warn";
    consentEl.hidden = false;
    announce("Consenso in attesa di approvazione nella tray del desktop");
  } else if (st.authorized) {
    consentEl.textContent = t("consent.approved", lang);
    consentEl.className = "nfc-badge nfc-badge--ok";
    consentEl.hidden = false;
    announce("Consenso approvato");
  } else {
    consentEl.hidden = true;
  }

  const { log = [] } = (await chrome.storage.local.get({ log: [] })) as { log: string[] };
  logEl.textContent = log.slice(0, 40).join("\n");
  logEmptyEl.hidden = log.length > 0;
  logEl.hidden = log.length === 0;

  const { origins = [] } = (await chrome.storage.sync.get({ origins: [] })) as { origins: string[] };
  originsEl.innerHTML = "";
  originsEmptyEl.hidden = origins.length > 0;
  for (const o of origins) {
    const li = document.createElement("li");
    li.textContent = o + " ";
    const del = document.createElement("button");
    del.textContent = "×";
    del.onclick = async () => {
      await chrome.storage.sync.set({ origins: origins.filter((x) => x !== o) });
      await refresh();
      announce("Origine rimossa");
    };
    li.appendChild(del);
    originsEl.appendChild(li);
  }

  const { requireHttps = true } = (await chrome.storage.sync.get({ requireHttps: true })) as {
    requireHttps: boolean;
  };
  reqHttpsEl.checked = requireHttps;
}

reqHttpsEl.onchange = async () => {
  await chrome.storage.sync.set({ requireHttps: reqHttpsEl.checked });
  await refresh();
  announce(reqHttpsEl.checked ? "HTTPS obbligatorio attivato" : "HTTPS obbligatorio disattivato");
  toast("Preferenza HTTPS aggiornata", "ok", 2000);
};

const testBtn = document.getElementById("test-select") as HTMLButtonElement;

testBtn.onclick = async () => {
  if (testBtn.disabled) return;
  // SELECT CIE AID (test connettività end-to-end, non autentica).
  const aid = "A0000002471001";
  const payloadHex = `00A4040007${aid}00`;
  testBtn.disabled = true;
  outEl.textContent = `TX ${payloadHex}…`;
  outEl.className = "";
  announce("Test APDU in corso");
  try {
    const r = (await chrome.runtime.sendMessage({
      kind: "transmit",
      payloadHex,
      timeoutMs: 8000,
    })) as { ok: boolean; reply?: { data_hex: string; sw1: number; sw2: number }; error?: string };
    outEl.textContent = r.ok
      ? `RX data=${r.reply!.data_hex} SW=${r.reply!.sw1.toString(16)}${r.reply!.sw2.toString(16)}`
      : `ERR ${r.error}`;
    outEl.className = r.ok ? "ok" : "ko";
    announce(r.ok ? "APDU eseguita con successo" : "Errore nell'esecuzione APDU");
    toast(r.ok ? "APDU eseguita" : "Errore APDU", r.ok ? "ok" : "err", 3000);
  } finally {
    testBtn.disabled = false;
  }
};

const addBtn = document.getElementById("add") as HTMLButtonElement;
const originHint = document.getElementById("origin-hint")!;

/** Origine accettata: URL assoluto https (mai http/ws in chiaro). */
function validOrigin(v: string): boolean {
  try {
    return new URL(v).protocol === "https:";
  } catch {
    return false;
  }
}

addBtn.onclick = async () => {
  const v = originInput.value.trim();
  if (!v) return;
  if (!validOrigin(v)) {
    originHint.textContent = t("origins.invalid", lang);
    originHint.hidden = false;
    announce("Origine non valida: deve essere un URL https");
    toast("Origine non valida (deve essere https)", "err", 3000);
    return;
  }
  originHint.hidden = true;
  const { origins = [] } = (await chrome.storage.sync.get({ origins: [] })) as { origins: string[] };
  if (!origins.includes(v)) origins.push(v);
  await chrome.storage.sync.set({ origins });
  originInput.value = "";
  await refresh();
  announce("Origine aggiunta");
  toast("Origine aggiunta", "ok", 2500);
};

originInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    addBtn.click();
  }
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.kind === "engine-event" && msg.event?.type === "card_status") {
    cardEl.textContent = msg.event.status;
    announce(`Stato carta: ${msg.event.status}`);
  }
  if (msg?.kind === "consent-status") void refresh();
});

await refresh();
setInterval(refresh, 3000);