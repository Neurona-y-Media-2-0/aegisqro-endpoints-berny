if (typeof importScripts === "function") {
  importScripts("crypto.js");
}

const API_ENDPOINTS = [
  "http://54.146.211.248:8080/v1",
  "http://127.0.0.1:8080/v1"
];
const EMBEDDED_API_KEY = "aegis-qro-team-token-2026";
const EMPLOYEE_ID = "emp_042";
const DEVICE_ID = "win_qro_01";

const SAFE_ICON = {
  16: "/icon-safe-16.png",
  24: "/icon-safe-24.png",
  32: "/icon-safe-32.png",
  48: "/icon-safe-48.png",
  128: "/icon-safe-128.png"
};
const ALERT_ICON = {
  16: "/icon-alert-16.png",
  24: "/icon-alert-24.png",
  32: "/icon-alert-32.png",
  48: "/icon-alert-48.png",
  128: "/icon-alert-128.png"
};

let cachedSafeImageData = null;
let cachedAlertImageData = null;

function buildShieldImageData(size, isAlert) {
  const canvas = new OffscreenCanvas(size, size);
  const ctx = canvas.getContext("2d");
  const s = size / 128;

  ctx.clearRect(0, 0, size, size);
  ctx.beginPath();
  ctx.moveTo(64 * s, 8 * s);
  ctx.lineTo(116 * s, 24 * s);
  ctx.lineTo(116 * s, 64 * s);
  ctx.lineTo(100 * s, 96 * s);
  ctx.lineTo(64 * s, 120 * s);
  ctx.lineTo(28 * s, 96 * s);
  ctx.lineTo(12 * s, 64 * s);
  ctx.lineTo(12 * s, 24 * s);
  ctx.closePath();

  ctx.fillStyle = isAlert ? "#DA291C" : "#1E8E3E";
  ctx.fill();
  ctx.lineWidth = Math.max(1, 5 * s);
  ctx.strokeStyle = isAlert ? "#9E1C13" : "#146C2E";
  ctx.stroke();

  ctx.strokeStyle = "#FFFFFF";
  ctx.fillStyle = "#FFFFFF";
  ctx.lineWidth = Math.max(2, 13 * s);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";

  if (isAlert) {
    ctx.beginPath();
    ctx.moveTo(64 * s, 34 * s);
    ctx.lineTo(64 * s, 72 * s);
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(64 * s, 93 * s, Math.max(1.5, 8 * s), 0, Math.PI * 2);
    ctx.fill();
  } else {
    ctx.beginPath();
    ctx.moveTo(39 * s, 64 * s);
    ctx.lineTo(56 * s, 82 * s);
    ctx.lineTo(90 * s, 44 * s);
    ctx.stroke();
  }

  return ctx.getImageData(0, 0, size, size);
}

function getSafeImageData() {
  if (!cachedSafeImageData) {
    cachedSafeImageData = {
      16: buildShieldImageData(16, false),
      24: buildShieldImageData(24, false),
      32: buildShieldImageData(32, false),
      48: buildShieldImageData(48, false)
    };
  }
  return cachedSafeImageData;
}

function getAlertImageData() {
  if (!cachedAlertImageData) {
    cachedAlertImageData = {
      16: buildShieldImageData(16, true),
      24: buildShieldImageData(24, true),
      32: buildShieldImageData(32, true),
      48: buildShieldImageData(48, true)
    };
  }
  return cachedAlertImageData;
}

const DEFAULT_DANGEROUS_EXTENSIONS = [
  ".exe", ".com", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
  ".wsf", ".wsh", ".js", ".jse", ".hta", ".scr", ".pif", ".cpl", ".reg",
  ".iso", ".img", ".vhd", ".vhdx", ".lnk", ".jar", ".apk", ".dll", ".sys",
  ".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".dmg", ".pkg", ".sh"
];
let DANGEROUS_EXTENSIONS = [...DEFAULT_DANGEROUS_EXTENSIONS];
const DOUBLE_EXT_RE = /(\.(pdf|xml|csv|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\.(exe|com|scr|bat|cmd|ps1|vbs|js|hta|lnk|msi|iso|zip|rar|7z)$|\.(exe|com|scr|bat|cmd|ps1|vbs|hta|msi)\.txt$)/i;

let PROTECTED_DOMAINS = [
  "apple-support.com",
  "sat.gob.mx",
  "bbva.mx",
  "banorte.com",
  "apolo.internal",
  "aegisqro.internal"
];

let BLACKLISTED_DOMAINS = [
  "xn--sat-gob-mx-99a.com",
  "recolector-externo.evil.org"
];

function isDomainBlacklisted(targetHost) {
  if (!targetHost || !BLACKLISTED_DOMAINS || !BLACKLISTED_DOMAINS.length) return null;
  const host = targetHost.toLowerCase().trim();
  for (const b of BLACKLISTED_DOMAINS) {
    const blocked = b.toLowerCase().trim();
    if (!blocked) continue;
    if (host === blocked) return blocked;
    if (host.endsWith("." + blocked)) return blocked;
    const strippedBlocked = blocked.replace(/^www\./, "");
    const strippedHost = host.replace(/^www\./, "");
    if (strippedHost === strippedBlocked || strippedHost.endsWith("." + strippedBlocked)) {
      return blocked;
    }
  }
  return null;
}

const HOMOGLYPH_MAP = {
  "\u0430": "a", "\u0410": "a", "\u0432": "b", "\u0412": "b",
  "\u0441": "c", "\u0421": "c", "\u0501": "d", "\u0435": "e", "\u0415": "e",
  "\u04bb": "h", "\u0456": "i", "\u0406": "i", "\u0458": "j", "\u0408": "j",
  "\u043a": "k", "\u041a": "k", "\u043c": "m", "\u041c": "m",
  "\u043d": "h", "\u041d": "h", "\u043e": "o", "\u041e": "o",
  "\u0440": "p", "\u0420": "p", "\u051b": "q", "\u0455": "s", "\u0405": "s",
  "\u0442": "t", "\u0422": "t", "\u0443": "y", "\u0423": "y",
  "\u0445": "x", "\u0425": "x", "\u051d": "w",
  "\u03b1": "a", "\u0391": "a", "\u03b2": "b", "\u0392": "b",
  "\u03b5": "e", "\u0395": "e", "\u03b6": "z", "\u0396": "z",
  "\u03b7": "h", "\u0397": "h", "\u03b9": "i", "\u0399": "i",
  "\u03ba": "k", "\u039a": "k", "\u03bc": "m", "\u039c": "m",
  "\u03bd": "n", "\u039d": "n", "\u03bf": "o", "\u039f": "o",
  "\u03c1": "p", "\u03a1": "p", "\u03c4": "t", "\u03a4": "t",
  "\u03c5": "y", "\u03a5": "y", "\u03c7": "x", "\u03a7": "x"
};

let wasmInstance = null;
const unsafeTabs = new Map();

async function initWasm() {
  try {
    const url = chrome.runtime.getURL("apolo_browser_wasm.wasm");
    const resp = await fetch(url);
    if (!resp.ok) throw new Error("Wasm not found");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    wasmInstance = instance;
    pushDomainsToWasm();
  } catch (_) {
    wasmInstance = null;
  }
}

initWasm();

function analyzeWithWasm(rawUrl) {
  if (!wasmInstance) return null;
  const { memory, alloc, dealloc, analyze_url_wasm } = wasmInstance.exports;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const urlBytes = encoder.encode(rawUrl);
  const inPtr = alloc(urlBytes.length);
  new Uint8Array(memory.buffer, inPtr, urlBytes.length).set(urlBytes);
  const outLenPtr = alloc(4);
  const outPtr = analyze_url_wasm(inPtr, urlBytes.length, outLenPtr);
  const outLen = new DataView(memory.buffer).getUint32(outLenPtr, true);
  const jsonStr = decoder.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  dealloc(inPtr, urlBytes.length);
  dealloc(outLenPtr, 4);
  dealloc(outPtr, outLen);
  const evt = JSON.parse(jsonStr);
  evt.timestamp = new Date().toISOString();
  return evt;
}

function levenshtein(a, b) {
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    let prev = dp[0];
    dp[0] = i + 1;
    for (let j = 0; j < b.length; j++) {
      const tmp = dp[j + 1];
      dp[j + 1] = Math.min(dp[j + 1] + 1, dp[j] + 1, prev + (a[i] === b[j] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length];
}

function analyzeUrlFallback(rawUrl) {
  let host = rawUrl;
  let punycodeUrl = rawUrl;
  try {
    const parsed = new URL(rawUrl);
    host = parsed.hostname;
    punycodeUrl = parsed.href;
  } catch (_) {}

  const hasCyrillic = /[\u0400-\u052F]/.test(host);
  const hasGreek = /[\u0370-\u03FF\u1F00-\u1FFF]/.test(host);
  const detectedScript = hasCyrillic && hasGreek ? "Mixed" : hasCyrillic ? "Cyrillic" : hasGreek ? "Greek" : "Latin";
  const skeleton = Array.from(host).map((c) => HOMOGLYPH_MAP[c] || c.toLowerCase()).join("");

  let bestScore = 0;
  let bestTarget = null;
  for (const target of PROTECTED_DOMAINS) {
    const maxLen = Math.max(skeleton.length, target.length) || 1;
    const score = Math.round((1 - levenshtein(skeleton, target) / maxLen) * 100) / 100;
    if (score > bestScore) {
      bestScore = score;
      bestTarget = target;
    }
  }

  const isNonLatin = detectedScript !== "Latin";
  const isExactLegit = !isNonLatin && bestTarget && bestTarget.toLowerCase() === host.toLowerCase();
  const isSuspicious = (isNonLatin && bestScore >= 0.75) || (!isExactLegit && bestScore >= 0.8);

  return {
    employee_id: EMPLOYEE_ID,
    device_id: DEVICE_ID,
    timestamp: new Date().toISOString(),
    event_type: isSuspicious ? "HOMOGRAPH_BLOCKED" : "CLEAN",
    details: {
      original_url: rawUrl,
      punycode_url: punycodeUrl,
      detected_script: detectedScript,
      similarity_score: bestScore,
      action_taken: isSuspicious ? "BLOCKED" : "ALLOWED"
    }
  };
}

// Chrome entrega las URLs de navegación ya en ASCII (punycode: xn--...). Hay que decodificarlas
// a Unicode antes del análisis, o el motor nunca ve las letras cirílicas/griegas.
const PUNY = { base: 36, tMin: 1, tMax: 26, skew: 38, damp: 700 };

function punyAdapt(delta, numPoints, first) {
  let k = 0;
  delta = first ? Math.floor(delta / PUNY.damp) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  for (; delta > (((PUNY.base - PUNY.tMin) * PUNY.tMax) >> 1); k += PUNY.base) {
    delta = Math.floor(delta / (PUNY.base - PUNY.tMin));
  }
  return Math.floor(k + ((PUNY.base + 1) * delta) / (delta + PUNY.skew));
}

function punycodeDecode(input) {
  const output = [];
  let n = 128;
  let i = 0;
  let bias = 72;
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) output.push(input.charCodeAt(j));
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
    const oldi = i;
    let w = 1;
    for (let k = PUNY.base; ; k += PUNY.base) {
      const cp = input.charCodeAt(index++);
      const digit = cp - 48 < 10 ? cp - 22 : cp - 65 < 26 ? cp - 65 : cp - 97 < 26 ? cp - 97 : PUNY.base;
      i += digit * w;
      const t = k <= bias ? PUNY.tMin : k >= bias + PUNY.tMax ? PUNY.tMax : k - bias;
      if (digit < t) break;
      w *= PUNY.base - t;
    }
    const out = output.length + 1;
    bias = punyAdapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

function toUnicodeUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname
      .split(".")
      .map((label) => (label.startsWith("xn--") ? punycodeDecode(label.slice(4)) : label))
      .join(".");
    return `${u.protocol}//${host}${u.port ? ":" + u.port : ""}${u.pathname}${u.search}${u.hash}`;
  } catch (_) {
    return rawUrl;
  }
}

function evaluateUrl(rawUrl) {
  const unicodeUrl = toUnicodeUrl(rawUrl);
  try {
    return analyzeWithWasm(unicodeUrl) || analyzeUrlFallback(unicodeUrl);
  } catch (_) {
    return analyzeUrlFallback(unicodeUrl);
  }
}

function detectNavigationSpoofing(rawUrl) {
  if (rawUrl.toLowerCase().startsWith("data:text/html")) {
    const lower = rawUrl.toLowerCase();
    if (lower.includes("<form") || lower.includes("password") || lower.includes("<input")) {
      return {
        eventType: "DATA_URI_PHISHING_BLOCKED",
        scriptLabel: "DataURI",
        score: 0.95,
        reason: "Esta página intentó cargar un formulario oculto sin sitio web real."
      };
    }
    return null;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return null;
  }

  if (parsed.username || parsed.password) {
    return {
      eventType: "URL_SPOOFING_BLOCKED",
      scriptLabel: "UserinfoSpoof",
      score: 0.98,
      reason: "Este enlace usa un truco en la dirección web para ocultar el sitio real al que te dirige."
    };
  }

  const host = parsed.hostname.toLowerCase();
  for (const target of PROTECTED_DOMAINS) {
    if (host !== target && !host.endsWith(`.${target}`) && host.includes(target)) {
      return {
        eventType: "SUBDOMAIN_SPOOFING_BLOCKED",
        scriptLabel: "SubdomainSpoof",
        score: 0.92,
        reason: `Esta dirección intenta hacerse pasar por ${target} usando un dominio falso.`
      };
    }
  }

  return null;
}

async function getActiveTabUnsafeState() {
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!activeTab) return false;
    const isBlockedPage = Boolean(activeTab.url && activeTab.url.includes("blocked.html"));
    return isBlockedPage || unsafeTabs.has(activeTab.id);
  } catch (_) {
    return false;
  }
}

async function getActiveAuthSession() {
  try {
    const { authSession } = await chrome.storage.local.get({ authSession: null });
    if (authSession && authSession.authenticated && authSession.tokenId) {
      return authSession;
    }
  } catch (_) {}
  return null;
}

async function syncExtensionIcon() {
  try {
    const auth = await getActiveAuthSession();
    if (!auth) {
      try {
        await chrome.action.setIcon({ imageData: getSafeImageData() });
      } catch (_) {
        await chrome.action.setIcon({ path: SAFE_ICON });
      }
      await chrome.action.setBadgeBackgroundColor({ color: "#6E6E73" });
      await chrome.action.setBadgeText({ text: "OFF" });
      return;
    }

    const { alertLog } = await chrome.storage.local.get({ alertLog: [] });
    const unreadCount = alertLog.filter((a) => a.unread).length;
    const isTabUnsafe = await getActiveTabUnsafeState();
    const isDanger = unreadCount > 0 || isTabUnsafe;

    try {
      await chrome.action.setIcon({
        imageData: isDanger ? getAlertImageData() : getSafeImageData()
      });
    } catch (_) {
      await chrome.action.setIcon({
        path: isDanger ? ALERT_ICON : SAFE_ICON
      });
    }

    if (isDanger) {
      await chrome.action.setBadgeBackgroundColor({ color: "#DA291C" });
      await chrome.action.setBadgeText({ text: unreadCount > 0 ? String(unreadCount) : "!" });
    } else {
      await chrome.action.setBadgeText({ text: "" });
    }
  } catch (_) {}
}

syncExtensionIcon();
chrome.runtime.onInstalled?.addListener(() => { syncExtensionIcon(); });
chrome.runtime.onStartup?.addListener(() => { syncExtensionIcon(); });
chrome.tabs.onActivated?.addListener(() => { syncExtensionIcon(); });
chrome.tabs.onUpdated?.addListener(async (tabId, changeInfo) => {
  if (changeInfo.url) {
    if (!changeInfo.url.includes("blocked.html")) {
      unsafeTabs.delete(tabId);

      const isHttp = changeInfo.url.startsWith("http://") || changeInfo.url.startsWith("https://");
      if (isHttp) {
        try {
          const u = new URL(changeInfo.url);
          const blockedRule = isDomainBlacklisted(u.hostname);
          if (blockedRule) {
            const auth = await getActiveAuthSession();
            if (auth) {
              const event = {
                employee_id: auth.employeeId || EMPLOYEE_ID,
                device_id: auth.deviceId || DEVICE_ID,
                timestamp: new Date().toISOString(),
                event_type: "BLACKLISTED_DOMAIN_BLOCKED",
                details: {
                  original_url: changeInfo.url,
                  punycode_url: changeInfo.url,
                  detected_script: "PolicyBlock",
                  similarity_score: 1.0,
                  action_taken: "BLOCKED",
                  blocked_domain: blockedRule,
                  host: u.hostname,
                  rule: "corporate_blacklist"
                }
              };
              const friendlyReason = `El sitio "${u.hostname}" está bloqueado por las políticas de seguridad de tu empresa.`;
              redirectTabToBlocked(tabId, event, friendlyReason);
              await sendTelemetry(event);
            }
          }
        } catch (_) {}
      }
    }
    syncExtensionIcon();
  }
});
chrome.tabs.onRemoved?.addListener((tabId) => {
  unsafeTabs.delete(tabId);
  syncExtensionIcon();
});

// Clasificación fija por tipo de evento: el servidor la usa para priorizar y agrupar sin adivinar.
const EVENT_META = {
  BLACKLISTED_DOMAIN_BLOCKED: { severity: "high", rule: "corporate_blacklist" },
  HOMOGRAPH_BLOCKED: { severity: "high", rule: "idn_homograph" },
  URL_SPOOFING_BLOCKED: { severity: "high", rule: "userinfo_in_url" },
  SUBDOMAIN_SPOOFING_BLOCKED: { severity: "high", rule: "brand_in_subdomain" },
  DATA_URI_PHISHING_BLOCKED: { severity: "high", rule: "data_uri_form" },
  DANGEROUS_DOWNLOAD_BLOCKED: { severity: "high", rule: "executable_download" },
  CLIPBOARD_HIJACK_BLOCKED: { severity: "critical", rule: "clickfix_command" },
  CREDENTIAL_EXPOSURE_BLOCKED: { severity: "high", rule: "password_exposure" },
  INSECURE_COOKIE_DETECTED: { severity: "low", rule: "session_cookie_flags" },
  INSECURE_HEADER_DETECTED: { severity: "low", rule: "session_header_flags" },
  DOWNLOAD_ALLOWED_TRUSTED: { severity: "info", rule: "trusted_origin_download" },
  DOWNLOAD_DELEGATED_TO_SANDBOX: { severity: "info", rule: "sandbox_handoff" },
  HEARTBEAT: { severity: "info", rule: "heartbeat" }
};

// Privacidad: la query y el hash pueden traer tokens, y un data: URI puede traer el formulario completo.
function stripUrl(raw) {
  if (!raw) return "";
  if (raw.toLowerCase().startsWith("data:")) return "data:text/html";
  return raw.split(/[?#]/)[0];
}

function hostOf(raw) {
  try {
    return new URL(raw).hostname;
  } catch (_) {
    return "";
  }
}

async function getSessionId() {
  const area = chrome.storage.session || chrome.storage.local;
  const { sessionId } = await area.get({ sessionId: null });
  if (sessionId) return sessionId;
  const id = crypto.randomUUID();
  await area.set({ sessionId: id });
  return id;
}

async function getInstallId() {
  const { installId } = await chrome.storage.local.get({ installId: null });
  if (installId) return installId;
  const id = crypto.randomUUID();
  await chrome.storage.local.set({ installId: id });
  return id;
}

async function getBrowserDeviceId() {
  const id = await getInstallId();
  return `dev_qro_${id.replace(/-/g, "").toLowerCase().slice(0, 8)}`;
}

// Campos extra solo se AGREGAN al contrato original; el servidor debe ignorar los que no conozca.
async function buildEnvelope(event) {
  const auth = await getActiveAuthSession();
  const browserDevId = (auth && auth.deviceId) ? auth.deviceId : await getBrowserDeviceId();
  const meta = EVENT_META[event.event_type] || { severity: "medium", rule: "unknown" };
  const { policy } = await chrome.storage.local.get({ policy: null });
  const d = event.details || {};
  return {
    ...event,
    employee_id: (auth && auth.group) ? auth.group : (event.employee_id || EMPLOYEE_ID),
    device_id: browserDevId,
    license_token: auth ? auth.tokenId : "",
    event_id: crypto.randomUUID(),
    session_id: await getSessionId(),
    install_id: await getInstallId(),
    extension_version: chrome.runtime.getManifest().version,
    policy_version: policy && policy.version ? policy.version : 0,
    utc_offset_min: -new Date().getTimezoneOffset(),
    severity: meta.severity,
    rule: meta.rule,
    details: {
      ...d,
      original_url: stripUrl(d.original_url),
      punycode_url: stripUrl(d.punycode_url),
      host: hostOf(d.punycode_url || d.original_url)
    }
  };
}

async function postEvent(ev) {
  const auth = await getActiveAuthSession();
  if (!auth) return false;

  const wirePayload = typeof encryptTelemetryEnvelope === "function"
    ? await encryptTelemetryEnvelope(ev, EMBEDDED_API_KEY)
    : ev;

  for (const base of API_ENDPOINTS) {
    try {
      const resp = await fetch(`${base}/telemetry/browser`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": EMBEDDED_API_KEY,
          "X-Session-Token": auth.tokenId,
          // Cabecera de cifrado esperada por AWS xotla-server
          "X-Aegis-Cipher": "AEGIS-SHA256-CTR-HMAC-V1"
        },
        body: JSON.stringify(wirePayload)
      });
      if (resp.ok) return true;
    } catch (_) {
      // Try next endpoint
    }
  }
  return false;
}

async function flushPending() {
  const { pendingEvents } = await chrome.storage.local.get({ pendingEvents: [] });
  const left = [];
  let failed = false;
  for (const ev of pendingEvents) {
    if (failed || !(await postEvent(ev))) {
      failed = true;
      left.push(ev);
    }
  }
  if (left.length !== pendingEvents.length) await chrome.storage.local.set({ pendingEvents: left });
}

// shortcut: leer-modificar-escribir sin lock; con ráfagas simultáneas offline podría perderse algún evento de la cola.
async function sendTelemetry(event) {
  const auth = await getActiveAuthSession();
  if (!auth) return;
  const out = await buildEnvelope(event);
  const { recentEvents, pendingEvents } = await chrome.storage.local.get({ recentEvents: [], pendingEvents: [] });
  await chrome.storage.local.set({ recentEvents: [out, ...recentEvents].slice(0, 30) });

  if (await postEvent(out)) {
    await chrome.storage.local.set({ connectionStatus: "online" });
    if (pendingEvents.length) await flushPending();
  } else {
    // Sin servidor: se guarda y se reenvía en el siguiente envío exitoso (event_id evita duplicados).
    await chrome.storage.local.set({
      connectionStatus: "offline",
      pendingEvents: [...pendingEvents, out].slice(-200)
    });
  }
}

async function triggerUserAlarm({ title, message, eventType, target, notifyTab }) {
  const { alertLog } = await chrome.storage.local.get({ alertLog: [] });
  const newAlert = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    eventType,
    title,
    message,
    target: target || "",
    timestamp: new Date().toISOString(),
    unread: true
  };

  await chrome.storage.local.set({
    alertLog: [newAlert, ...alertLog].slice(0, 50)
  });

  await syncExtensionIcon();

  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: chrome.runtime.getURL("icon-alert-128.png"),
      title: `Apolo: ${title}`,
      message,
      priority: 2
    });
  } catch (_) {}

  if (notifyTab) {
    try {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab && activeTab.id) {
        chrome.tabs.sendMessage(activeTab.id, {
          type: "APOLO_SHOW_ALARM",
          title,
          message
        }).catch(() => {});
      }
    } catch (_) {}
  }
}

function redirectTabToBlocked(tabId, event, friendlyReason) {
  const blockedUrl = chrome.runtime.getURL("blocked.html") +
    `?url=${encodeURIComponent(event.details.original_url)}` +
    `&punycode=${encodeURIComponent(event.details.punycode_url)}` +
    `&script=${encodeURIComponent(event.details.detected_script)}` +
    `&score=${encodeURIComponent(event.details.similarity_score)}` +
    `&reason=${encodeURIComponent(friendlyReason)}`;
  chrome.tabs.update(tabId, { url: blockedUrl });
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const auth = await getActiveAuthSession();
  if (!auth) return;
  const url = details.url || "";
  const isHttp = url.startsWith("http://") || url.startsWith("https://");
  const isDataHtml = url.toLowerCase().startsWith("data:text/html");
  if (!isHttp && !isDataHtml) return;

  if (isHttp) {
    try {
      const u = new URL(url);
      const blockedRule = isDomainBlacklisted(u.hostname);
      if (blockedRule) {
        const event = {
          employee_id: auth.employeeId || EMPLOYEE_ID,
          device_id: auth.deviceId || DEVICE_ID,
          timestamp: new Date().toISOString(),
          event_type: "BLACKLISTED_DOMAIN_BLOCKED",
          details: {
            original_url: url,
            punycode_url: url,
            detected_script: "PolicyBlock",
            similarity_score: 1.0,
            action_taken: "BLOCKED",
            blocked_domain: blockedRule,
            host: u.hostname,
            rule: "corporate_blacklist"
          }
        };
        const friendlyReason = `El sitio "${u.hostname}" está bloqueado por las políticas de seguridad de tu empresa.`;
        redirectTabToBlocked(details.tabId, event, friendlyReason);
        await sendTelemetry(event);
        await triggerUserAlarm({
          title: "Sitio bloqueado por la empresa",
          message: friendlyReason,
          eventType: "BLACKLISTED_DOMAIN_BLOCKED",
          target: u.hostname,
          notifyTab: false
        });
        return;
      }
    } catch (_) {}
  }

  const spoof = detectNavigationSpoofing(url);
  if (spoof) {
    const event = {
      employee_id: EMPLOYEE_ID,
      device_id: DEVICE_ID,
      timestamp: new Date().toISOString(),
      event_type: spoof.eventType,
      details: {
        original_url: url,
        punycode_url: url,
        detected_script: spoof.scriptLabel,
        similarity_score: spoof.score,
        action_taken: "BLOCKED"
      }
    };
    redirectTabToBlocked(details.tabId, event, spoof.reason);
    await sendTelemetry(event);
    await triggerUserAlarm({
      title: "Página falsa bloqueada",
      message: spoof.reason,
      eventType: spoof.eventType,
      target: url,
      notifyTab: false
    });
    return;
  }

  if (!isHttp) return;

  const event = evaluateUrl(url);
  if (event.event_type === "HOMOGRAPH_BLOCKED") {
    const friendlyReason = "Esta página imita un sitio legítimo usando letras engañosas de otro alfabeto para robar tus datos.";
    redirectTabToBlocked(details.tabId, event, friendlyReason);
    await sendTelemetry(event);
    await triggerUserAlarm({
      title: "Página falsa bloqueada",
      message: friendlyReason,
      eventType: event.event_type,
      target: event.details.original_url,
      notifyTab: false
    });
  }
});

// Auditoría silenciosa de Headers HTTP hacia el SOC (sin molestar al usuario)
chrome.webRequest.onHeadersReceived.addListener(
  async (details) => {
    if (details.type !== "main_frame" || !details.responseHeaders) return;
    const setCookies = details.responseHeaders.filter(
      (h) => h.name.toLowerCase() === "set-cookie"
    );
    const insecure = setCookies.some((h) => {
      const val = (h.value || "").toLowerCase();
      return (val.includes("session") || val.includes("auth") || val.includes("token")) &&
        (!val.includes("httponly") || !val.includes("secure"));
    });
    if (insecure) {
      await sendTelemetry({
        employee_id: EMPLOYEE_ID,
        device_id: DEVICE_ID,
        timestamp: new Date().toISOString(),
        event_type: "INSECURE_HEADER_DETECTED",
        details: {
          original_url: details.url,
          punycode_url: details.url,
          detected_script: "HTTP",
          similarity_score: 0.85,
          action_taken: "FLAGGED",
          indicator: "set_cookie_missing_httponly_or_secure"
        }
      });
    }
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

// Auditoría silenciosa de Cookies inseguras hacia el SOC (sin molestar al usuario)
chrome.cookies.onChanged.addListener(async (changeInfo) => {
  if (changeInfo.removed) return;
  const c = changeInfo.cookie;
  const name = (c.name || "").toLowerCase();
  if ((name.includes("session") || name.includes("auth") || name.includes("token")) && (!c.httpOnly || !c.secure)) {
    await sendTelemetry({
      employee_id: EMPLOYEE_ID,
      device_id: DEVICE_ID,
      timestamp: new Date().toISOString(),
      event_type: "INSECURE_COOKIE_DETECTED",
      details: {
        original_url: `https://${c.domain}${c.path}`,
        punycode_url: `https://${c.domain}${c.path}`,
        detected_script: "Cookie",
        similarity_score: 0.8,
        action_taken: "FLAGGED",
        indicator: [!c.httpOnly && "no_httponly", !c.secure && "no_secure", c.sameSite === "no_restriction" && "samesite_none"].filter(Boolean).join(",")
      }
    });
  }
});

// Orígenes internos de confianza para descargas de herramientas corporativas.
// No es un bypass: el usuario no puede editar ni saltarse esta lista, la define TI en el código de la
// extensión. Debe ser HTTPS y el host exacto (o subdominio) tras la redirección; los demás siguen bloqueados.
// shortcut: lista fija en código; cuando el servidor SOC exponga una política, cargarla desde ahí.
let TRUSTED_DOWNLOAD_HOSTS = ["apolo.internal", "aegisqro.internal"];

function isTrustedHost(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    return TRUSTED_DOWNLOAD_HOSTS.some((h) => u.hostname === h || u.hostname.endsWith(`.${h}`));
  } catch (_) {
    return false;
  }
}

function isTrustedDownloadSource(item) {
  if (!isTrustedHost(item.url || "")) return false;
  // Si hubo redirección, el destino final también debe ser interno.
  return !item.finalUrl || isTrustedHost(item.finalUrl);
}

const blockedDownloadIds = new Set();
const delegatedDownloadIds = new Set();
const recentBlockedUrls = new Map();

function markRecentBlockedUrl(urlKey) {
  const now = Date.now();
  for (const [k, ts] of recentBlockedUrls) {
    if (now - ts > 3000) recentBlockedUrls.delete(k);
  }
  if (recentBlockedUrls.has(urlKey)) return false;
  recentBlockedUrls.set(urlKey, now);
  return true;
}

function extractDownloadFileInfo(filename, rawUrl) {
  let fileNameOnly = "";
  if (filename) {
    fileNameOnly = filename.split(/[\\/]/).pop() || "";
  }
  if (!fileNameOnly && rawUrl) {
    try {
      const u = new URL(rawUrl);
      const lastSeg = u.pathname.split("/").filter(Boolean).pop() || "";
      try { fileNameOnly = decodeURIComponent(lastSeg); } catch (_) { fileNameOnly = lastSeg; }
    } catch (_) {
      fileNameOnly = rawUrl.split(/[?#]/)[0].split(/[\\/]/).pop() || "";
    }
  }
  fileNameOnly = fileNameOnly.trim() || "archivo";
  const extMatch = fileNameOnly.match(/(\.[a-z0-9]{1,10})$/i);
  const ext = extMatch ? extMatch[1].toLowerCase() : "";
  const isDoubleExt = DOUBLE_EXT_RE.test(fileNameOnly);
  return { fileNameOnly, ext, isDoubleExt };
}

function isDangerousFileInfo(info) {
  if (!info || !info.fileNameOnly) return false;
  if (info.isDoubleExt) return true;
  const lower = info.fileNameOnly.toLowerCase();
  return DANGEROUS_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

// Solo se bloquea en seco desde el navegador cuando el archivo finge ser otro con doble extensión
// (ej. factura.pdf.exe, eicar.com.txt) o es la muestra explícita de prueba EICAR. El resto de descargas
// (.exe, .msi, .zip, .pdf, herramientas) no interrumpen al usuario: bajan a Descargas y el Sandbox de
// Windows las inspecciona/aísla automáticamente sin frenar su trabajo.
function isBrowserBlockRequired(info) {
  if (!info || !info.fileNameOnly) return false;
  if (info.isDoubleExt) return true;
  return /\beicar\b.*\.(com|exe|zip|txt)$/i.test(info.fileNameOnly);
}

async function delegateDownloadToSandbox(downloadItem, info) {
  const rawUrl = downloadItem.finalUrl || downloadItem.url || "";
  if (rawUrl.startsWith("chrome-extension://")) return;
  if (delegatedDownloadIds.has(downloadItem.id) || blockedDownloadIds.has(downloadItem.id)) return;
  delegatedDownloadIds.add(downloadItem.id);

  await sendTelemetry({
    employee_id: EMPLOYEE_ID,
    device_id: DEVICE_ID,
    timestamp: new Date().toISOString(),
    event_type: "DOWNLOAD_DELEGATED_TO_SANDBOX",
    details: {
      original_url: rawUrl || info.fileNameOnly,
      punycode_url: rawUrl || info.fileNameOnly,
      detected_script: "SandboxHandoff",
      similarity_score: 0.25,
      action_taken: "DELEGATED_SANDBOX",
      file: {
        name: info.fileNameOnly,
        ext: info.ext,
        double_extension: false,
        mime: downloadItem.mime || "",
        referrer_host: hostOf(downloadItem.referrer || "")
      }
    }
  });
}

function buildDownloadBlockedEvent(rawUrl, info, mime, referrer, scriptOverride) {
  return {
    employee_id: EMPLOYEE_ID,
    device_id: DEVICE_ID,
    timestamp: new Date().toISOString(),
    event_type: "DANGEROUS_DOWNLOAD_BLOCKED",
    details: {
      original_url: rawUrl || info.fileNameOnly,
      punycode_url: rawUrl || info.fileNameOnly,
      detected_script: scriptOverride || (info.isDoubleExt ? "DoubleExtension" : "Executable"),
      similarity_score: 1.0,
      action_taken: "BLOCKED",
      file: {
        name: info.fileNameOnly,
        ext: info.ext,
        double_extension: info.isDoubleExt,
        mime: mime || "",
        referrer_host: hostOf(referrer || "")
      }
    }
  };
}

async function blockUntrustedDownload(downloadItem, info) {
  const rawUrl = downloadItem.finalUrl || downloadItem.url || "";
  if (rawUrl.startsWith("chrome-extension://")) return;
  if (blockedDownloadIds.has(downloadItem.id)) return;
  blockedDownloadIds.add(downloadItem.id);

  try { await chrome.downloads.cancel(downloadItem.id); } catch (_) {}
  try { await chrome.downloads.erase({ id: downloadItem.id }); } catch (_) {}

  const key = stripUrl(rawUrl) || `id:${downloadItem.id}`;
  if (!markRecentBlockedUrl(key)) return;

  const msg = info.isDoubleExt
    ? `Se canceló el archivo "${info.fileNameOnly}" porque oculta un programa peligroso con doble extensión.`
    : `Se canceló la descarga de "${info.fileNameOnly}" porque puede contener software malicioso.`;

  const event = buildDownloadBlockedEvent(rawUrl, info, downloadItem.mime, downloadItem.referrer);
  await sendTelemetry(event);
  await triggerUserAlarm({
    title: "Archivo peligroso cancelado",
    message: msg,
    eventType: event.event_type,
    target: info.fileNameOnly,
    notifyTab: true
  });
}

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  if (!(await getActiveAuthSession())) return;
  if (isTrustedDownloadSource(downloadItem)) {
    // Auditoría silenciosa al SOC; no se cancela ni se alarma al usuario.
    const info = extractDownloadFileInfo(downloadItem.filename, downloadItem.url);
    await sendTelemetry({
      employee_id: EMPLOYEE_ID,
      device_id: DEVICE_ID,
      timestamp: new Date().toISOString(),
      event_type: "DOWNLOAD_ALLOWED_TRUSTED",
      details: {
        original_url: downloadItem.url,
        punycode_url: downloadItem.url,
        detected_script: "TrustedOrigin",
        similarity_score: 0,
        action_taken: "ALLOWED",
        file: {
          name: info.fileNameOnly,
          mime: downloadItem.mime || "",
          referrer_host: hostOf(downloadItem.referrer || "")
        }
      }
    });
    return;
  }

  const info = extractDownloadFileInfo(downloadItem.filename, downloadItem.finalUrl || downloadItem.url);
  if (isBrowserBlockRequired(info)) {
    await blockUntrustedDownload(downloadItem, info);
  } else if (isDangerousFileInfo(info)) {
    await delegateDownloadToSandbox(downloadItem, info);
  }
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (blockedDownloadIds.has(delta.id)) return;
  if (!delta.url && !delta.filename) return;
  if (!(await getActiveAuthSession())) return;
  try {
    const [item] = await chrome.downloads.search({ id: delta.id });
    if (!item || isTrustedDownloadSource(item)) return;
    const info = extractDownloadFileInfo(item.filename, item.finalUrl || item.url);
    if (isBrowserBlockRequired(info)) {
      await blockUntrustedDownload(item, info);
    } else if (isDangerousFileInfo(info)) {
      await delegateDownloadToSandbox(item, info);
    }
  } catch (_) {}
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return;

  if (msg.type === "APOLO_AUTH_UPDATED") {
    (async () => {
      await syncExtensionIcon();
      const auth = await getActiveAuthSession();
      if (auth) {
        await refreshPolicy(true);
        await sendHeartbeat();
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (msg.type === "APOLO_CONTENT_THREAT") {
    if (sender?.tab?.id) {
      unsafeTabs.set(sender.tab.id, msg.url || sender.tab.url || "");
    }
    const event = {
      employee_id: EMPLOYEE_ID,
      device_id: DEVICE_ID,
      timestamp: new Date().toISOString(),
      event_type: msg.eventType || "CONTENT_THREAT_BLOCKED",
      details: {
        original_url: msg.url || "",
        punycode_url: msg.url || "",
        detected_script: msg.scriptLabel || "DOM",
        similarity_score: 0.95,
        action_taken: "BLOCKED",
        indicator: msg.indicator || "",
        page_host: hostOf(sender?.tab?.url || "")
      }
    };
    sendTelemetry(event);
    triggerUserAlarm({
      title: msg.friendlyTitle || "Amenaza detenida",
      message: msg.friendlyMessage || "Se bloqueó una acción sospechosa en esta página.",
      eventType: event.event_type,
      target: msg.url || "",
      notifyTab: false
    });
  } else if (msg.type === "APOLO_SUSPICIOUS_HOST" && sender?.tab?.id) {
    const event = evaluateUrl(msg.url);
    if (event.event_type === "HOMOGRAPH_BLOCKED") {
      const friendlyReason = "Esta página imita un sitio legítimo usando letras engañosas de otro alfabeto para robar tus datos.";
      redirectTabToBlocked(sender.tab.id, event, friendlyReason);
      sendTelemetry(event);
      triggerUserAlarm({
        title: "Página falsa bloqueada",
        message: friendlyReason,
        eventType: event.event_type,
        target: event.details.original_url,
        notifyTab: false
      });
    }
  } else if (msg.type === "APOLO_EICAR_BLOCKED" && sender?.tab?.id) {
    const pageUrl = msg.url || sender.tab.url || "";
    if (!isTrustedHost(pageUrl)) {
      const info = extractDownloadFileInfo("", pageUrl);
      const friendlyReason = "Se bloqueó un archivo de prueba antimalware (EICAR).";
      const event = buildDownloadBlockedEvent(pageUrl, info, "text/plain", "", "EICAR");
      redirectTabToBlocked(sender.tab.id, event, friendlyReason);
      sendTelemetry(event);
      triggerUserAlarm({
        title: "Archivo peligroso bloqueado",
        message: friendlyReason,
        eventType: event.event_type,
        target: info.fileNameOnly,
        notifyTab: false
      });
    }
  } else if (msg.type === "APOLO_ACK_ALERTS") {
    (async () => {
      const { alertLog } = await chrome.storage.local.get({ alertLog: [] });
      const marked = alertLog.map((a) => ({ ...a, unread: false }));
      unsafeTabs.clear();
      await chrome.storage.local.set({ alertLog: marked });
      await syncExtensionIcon();
      sendResponse({ ok: true });
    })();
    return true;
  } else if (msg.type === "APOLO_CLEAR_LOG") {
    (async () => {
      unsafeTabs.clear();
      await chrome.storage.local.set({ alertLog: [] });
      await syncExtensionIcon();
      sendResponse({ ok: true });
    })();
    return true;
  } else if (msg.type === "APOLO_GET_TAB_STATE") {
    (async () => {
      await syncExtensionIcon();
      const isTabUnsafe = await getActiveTabUnsafeState();
      sendResponse({ isTabUnsafe });
    })();
    return true;
  } else if (msg.type === "AEGIS_REFRESH_POLICY") {
    (async () => {
      await refreshPolicy(true);
      sendResponse({ ok: true });
    })();
    return true;
  } else if (msg.type === "AEGIS_CHECK_NAV_HOST" && sender?.tab?.id) {
    const rawHost = msg.host || hostOf(msg.url || "");
    const blockedRule = isDomainBlacklisted(rawHost);
    if (blockedRule && (!sender.tab.url || !sender.tab.url.includes("blocked.html"))) {
      (async () => {
        const auth = await getActiveAuthSession();
        if (auth) {
          const event = {
            employee_id: auth.employeeId || EMPLOYEE_ID,
            device_id: auth.deviceId || DEVICE_ID,
            timestamp: new Date().toISOString(),
            event_type: "BLACKLISTED_DOMAIN_BLOCKED",
            details: {
              original_url: msg.url || sender.tab.url || "",
              punycode_url: msg.url || sender.tab.url || "",
              detected_script: "PolicyBlock",
              similarity_score: 1.0,
              action_taken: "BLOCKED",
              blocked_domain: blockedRule,
              host: rawHost,
              rule: "corporate_blacklist"
            }
          };
          const friendlyReason = `El sitio "${rawHost}" está bloqueado por las políticas de seguridad de tu empresa.`;
          redirectTabToBlocked(sender.tab.id, event, friendlyReason);
          await sendTelemetry(event);
          await triggerUserAlarm({
            title: "Sitio bloqueado por la empresa",
            message: friendlyReason,
            eventType: "BLACKLISTED_DOMAIN_BLOCKED",
            target: rawHost,
            notifyTab: false
          });
        }
      })();
    }
  }
});

// ---- Política administrada por TI -------------------------------------------------------------
// El servidor publica GET {API}/policy (ver docs/ADMIN_POLICY_CONTRACT.md). Aquí se valida con
// reglas estrictas: una política mal formada se ignora y se conserva la anterior o los valores por
// defecto, nunca se aplica a medias algo inválido.
const HOST_RE = /^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z0-9-]+$/;
const EXT_RE = /^\.[a-z0-9]{1,10}$/;
const POLICY_MIN_INTERVAL_MS = 10 * 1000;

function cleanList(list, test, allowEmpty) {
  if (!Array.isArray(list) || list.length > 500) return null;
  const out = list
    .filter((x) => typeof x === "string")
    .map((x) => x.trim().toLowerCase())
    .filter((x) => test.test(x));
  if (out.length === 0 && !(allowEmpty && list.length === 0)) return null;
  return out;
}

function pushDomainsToWasm() {
  if (!wasmInstance) return;
  try {
    const { memory, alloc, dealloc, set_protected_domains_wasm } = wasmInstance.exports;
    if (!set_protected_domains_wasm) return;
    const bytes = new TextEncoder().encode(PROTECTED_DOMAINS.join(","));
    const ptr = alloc(bytes.length);
    new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
    set_protected_domains_wasm(ptr, bytes.length);
    dealloc(ptr, bytes.length);
  } catch (_) {}
}

function applyPolicy(policy) {
  if (!policy || typeof policy !== "object") return false;
  const trusted = cleanList(policy.trusted_download_hosts, HOST_RE, true);
  const protectedList = cleanList(policy.protected_domains, HOST_RE, false);
  const extensions = cleanList(policy.dangerous_extensions, EXT_RE, false);
  const blacklisted = cleanList(policy.blacklisted_sites || policy.blocked_domains, HOST_RE, true);

  if (!trusted && !protectedList && !extensions && blacklisted === null) return false;
  if (trusted) TRUSTED_DOWNLOAD_HOSTS = trusted;
  if (protectedList) PROTECTED_DOMAINS = protectedList;
  if (blacklisted !== null) BLACKLISTED_DOMAINS = blacklisted;
  if (extensions) {
    DANGEROUS_EXTENSIONS = (policy.version || 0) <= 1
      ? Array.from(new Set([...DEFAULT_DANGEROUS_EXTENSIONS, ...extensions]))
      : extensions;
  }
  pushDomainsToWasm();
  return true;
}

async function refreshPolicy(force) {
  const auth = await getActiveAuthSession();
  if (!auth) return;

  for (const base of API_ENDPOINTS) {
    try {
      const entResp = await fetch(`${base}/enterprise`, {
        signal: AbortSignal.timeout(3500)
      });
      if (entResp.ok) {
        const entData = await entResp.json();
        const tokens = Array.isArray(entData.client_tokens) ? entData.client_tokens : [];
        const found = tokens.find((t) => t.token_id === auth.tokenId);
        if (!found || found.status === "REVOKED" || found.status === "SUSPENDED") {
          await chrome.storage.local.set({ authSession: null });
          await syncExtensionIcon();
          return;
        }
      }
      break;
    } catch (_) {}
  }

  const { policyFetchedAt } = await chrome.storage.local.get({ policyFetchedAt: 0 });
  if (!force && Date.now() - policyFetchedAt < POLICY_MIN_INTERVAL_MS) return;
  for (const base of API_ENDPOINTS) {
    try {
      const resp = await fetch(`${base}/policy`, {
        headers: {
          "X-API-Key": EMBEDDED_API_KEY,
          "X-Session-Token": auth.tokenId
        },
        signal: AbortSignal.timeout(4000)
      });
      if (!resp.ok) continue;
      const policy = await resp.json();
      if (applyPolicy(policy)) {
        await chrome.storage.local.set({
          policy,
          blacklistedDomains: BLACKLISTED_DOMAINS,
          policyFetchedAt: Date.now()
        });
        return;
      }
    } catch (_) {
      // probar el siguiente endpoint; si ninguno responde se queda la política en caché
    }
  }
}

async function loadCachedPolicy() {
  const { policy, blacklistedDomains } = await chrome.storage.local.get({ policy: null, blacklistedDomains: null });
  if (Array.isArray(blacklistedDomains)) BLACKLISTED_DOMAINS = blacklistedDomains;
  if (policy) applyPolicy(policy);
  await refreshPolicy(false);
}

// Latido: el servidor sabe que el equipo sigue protegido, con qué versión y política. Si deja de llegar,
// la extensión fue desactivada o quitada.
async function sendHeartbeat() {
  const { alertLog, pendingEvents, policyFetchedAt } = await chrome.storage.local.get({
    alertLog: [],
    pendingEvents: [],
    policyFetchedAt: 0
  });
  await sendTelemetry({
    employee_id: EMPLOYEE_ID,
    device_id: DEVICE_ID,
    timestamp: new Date().toISOString(),
    event_type: "HEARTBEAT",
    details: {
      original_url: "",
      punycode_url: "",
      detected_script: "N/A",
      similarity_score: 0,
      action_taken: "NONE",
      alerts_in_log: alertLog.length,
      unread_alerts: alertLog.filter((a) => a.unread).length,
      pending_events: pendingEvents.length,
      policy_age_min: policyFetchedAt ? Math.round((Date.now() - policyFetchedAt) / 60000) : -1
    }
  });
}

loadCachedPolicy();
chrome.alarms.create("apolo-policy", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "apolo-policy" || alarm.name === "aegis-policy") refreshPolicy(true).finally(sendHeartbeat);
});
chrome.runtime.onInstalled?.addListener(() => { refreshPolicy(true).finally(sendHeartbeat); });
chrome.runtime.onStartup?.addListener(() => { refreshPolicy(true).finally(sendHeartbeat); });
