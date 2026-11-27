const DEFAULT_API_BASE = "http://127.0.0.1:8080/v1";
const DEFAULT_API_KEY = "aegisqro-team-key";
const EMPLOYEE_ID = "emp_042";
const DEVICE_ID = "win_qro_01";

const DANGEROUS_EXTENSIONS = [".exe", ".bat", ".ps1", ".msi", ".zip"];
const PROTECTED_DOMAINS = [
  "apple-support.com",
  "sat.gob.mx",
  "bbva.mx",
  "banorte.com",
  "aegisqro.internal"
];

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

async function initWasm() {
  try {
    const url = chrome.runtime.getURL("aegis_browser_wasm.wasm");
    const resp = await fetch(url);
    if (!resp.ok) throw new Error("Wasm not found");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    wasmInstance = instance;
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

function evaluateUrl(rawUrl) {
  try {
    return analyzeWithWasm(rawUrl) || analyzeUrlFallback(rawUrl);
  } catch (_) {
    return analyzeUrlFallback(rawUrl);
  }
}

async function sendTelemetry(event) {
  const { apiBase, apiKey, recentEvents } = await chrome.storage.local.get({
    apiBase: DEFAULT_API_BASE,
    apiKey: DEFAULT_API_KEY,
    recentEvents: []
  });

  const updated = [event, ...recentEvents].slice(0, 20);
  await chrome.storage.local.set({ recentEvents: updated });

  try {
    await fetch(`${apiBase}/telemetry/browser`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": apiKey
      },
      body: JSON.stringify(event)
    });
  } catch (_) {
    // Backend may be offline during local/demo runs
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!details.url.startsWith("http://") && !details.url.startsWith("https://")) return;

  const event = evaluateUrl(details.url);
  if (event.event_type === "HOMOGRAPH_BLOCKED") {
    const blockedUrl = chrome.runtime.getURL("blocked.html") +
      `?url=${encodeURIComponent(event.details.original_url)}` +
      `&punycode=${encodeURIComponent(event.details.punycode_url)}` +
      `&script=${encodeURIComponent(event.details.detected_script)}` +
      `&score=${encodeURIComponent(event.details.similarity_score)}`;
    chrome.tabs.update(details.tabId, { url: blockedUrl });
    await sendTelemetry(event);
  }
});

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  const target = (downloadItem.filename || downloadItem.url || "").toLowerCase();
  const matchedExt = DANGEROUS_EXTENSIONS.find((ext) => target.endsWith(ext));
  if (!matchedExt) return;

  try {
    await chrome.downloads.cancel(downloadItem.id);
  } catch (_) {}

  const event = {
    employee_id: EMPLOYEE_ID,
    device_id: DEVICE_ID,
    timestamp: new Date().toISOString(),
    event_type: "DANGEROUS_DOWNLOAD_BLOCKED",
    details: {
      original_url: downloadItem.url || target,
      punycode_url: downloadItem.url || target,
      detected_script: "N/A",
      similarity_score: 1.0,
      action_taken: "BLOCKED"
    }
  };
  await sendTelemetry(event);
});
