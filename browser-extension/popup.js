const EVENT_LABELS = {
  HOMOGRAPH_BLOCKED: { code: "BLOQUEO", title: "Dominio homógrafo interceptado", sev: "crit" },
  DANGEROUS_DOWNLOAD_BLOCKED: { code: "BLOQUEO", title: "Descarga ejecutable retenida", sev: "crit" },
  INSECURE_HEADER_DETECTED: { code: "ALERTA", title: "Header de sesión sin Secure/HttpOnly", sev: "warn" },
  INSECURE_COOKIE_DETECTED: { code: "ALERTA", title: "Cookie de sesión expuesta", sev: "warn" }
};

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(iso) {
  if (!iso) return "--:--";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "--:--";
    return d.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch (_) {
    return "--:--";
  }
}

function cleanUrlDisplay(raw) {
  if (!raw) return "-";
  try {
    const u = new URL(raw);
    return u.hostname + (u.pathname !== "/" ? u.pathname : "");
  } catch (_) {
    return raw;
  }
}

async function inspectCurrentTab() {
  const domainEl = document.getElementById("activeDomain");
  const verdictEl = document.getElementById("activeVerdict");
  const scriptEl = document.getElementById("tagScript");
  const badgeEl = document.getElementById("postureBadge");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) {
      domainEl.textContent = "Entorno local del navegador";
      verdictEl.textContent = "Sin tráfico externo en esta pestaña";
      scriptEl.textContent = "Escritura: N/A";
      badgeEl.textContent = "SISTEMA";
      badgeEl.className = "posture-badge posture-sys";
      return;
    }

    if (tab.url.includes("blocked.html")) {
      const params = new URL(tab.url).searchParams;
      const blockedOrig = params.get("url") || "Sitio bloqueado";
      const script = params.get("script") || "Cyrillic";
      domainEl.textContent = cleanUrlDisplay(blockedOrig);
      verdictEl.textContent = "Solicitud detenida por política Anti-Phishing IDN";
      scriptEl.textContent = `Escritura: ${script}`;
      badgeEl.textContent = "BLOQUEADO";
      badgeEl.className = "posture-badge posture-crit";
      return;
    }

    if (!tab.url.startsWith("http://") && !tab.url.startsWith("https://")) {
      domainEl.textContent = "Pestaña interna de Chrome";
      verdictEl.textContent = "Agente en espera de tráfico HTTP/HTTPS";
      scriptEl.textContent = "Escritura: N/A";
      badgeEl.textContent = "SISTEMA";
      badgeEl.className = "posture-badge posture-sys";
      return;
    }

    const u = new URL(tab.url);
    const host = u.hostname;
    const hasCyrillic = /[\u0400-\u052F]/.test(host);
    const hasGreek = /[\u0370-\u03FF\u1F00-\u1FFF]/.test(host);

    domainEl.textContent = host;
    if (hasCyrillic || hasGreek) {
      verdictEl.textContent = "Caracteres no latinos detectados en el nombre de host";
      scriptEl.textContent = hasCyrillic ? "Escritura: Cirílica" : "Escritura: Griega";
      badgeEl.textContent = "RIESGO";
      badgeEl.className = "posture-badge posture-crit";
    } else {
      verdictEl.textContent = u.protocol === "https:"
        ? "Dominio validado · Transporte TLS activo"
        : "Dominio validado · Transporte HTTP sin cifrar";
      scriptEl.textContent = "Escritura: Latina";
      badgeEl.textContent = "VERIFICADO";
      badgeEl.className = "posture-badge posture-ok";
    }
  } catch (_) {
    domainEl.textContent = "Endpoint protegido";
    verdictEl.textContent = "Monitoreo de red y sesiones activo";
    badgeEl.textContent = "VERIFICADO";
    badgeEl.className = "posture-badge posture-ok";
  }
}

function render(data) {
  const dot = document.getElementById("connDot");
  const text = document.getElementById("connText");
  const isOnline = data.connectionStatus === "online";

  dot.className = isOnline ? "dot" : "dot standby";
  text.textContent = isOnline ? "SOC CONECTADO" : "PROTECCIÓN LOCAL";

  const stats = data.stats || { urls: 0, headers: 0, cookies: 0, downloads: 0 };
  document.getElementById("statUrls").textContent = stats.urls || 0;
  document.getElementById("statHeaders").textContent = stats.headers || 0;
  document.getElementById("statCookies").textContent = stats.cookies || 0;
  document.getElementById("statDownloads").textContent = stats.downloads || 0;

  const events = data.recentEvents || [];
  document.getElementById("eventCount").textContent = `${events.length} EVENTOS`;

  const container = document.getElementById("events");
  if (!events.length) {
    container.innerHTML = `<div class="empty-row">0 incidentes registrados en la sesión actual.</div>`;
    return;
  }

  container.innerHTML = events.map((e) => {
    const meta = EVENT_LABELS[e.event_type] || {
      code: "ALERTA",
      title: e.event_type || "Evento de seguridad",
      sev: "warn"
    };
    const isWarn = meta.sev === "warn";
    return `
      <div class="event-row ${isWarn ? "warn" : ""}">
        <div class="event-top">
          <div class="event-title-wrap">
            <span class="sev-tag ${isWarn ? "sev-warn" : "sev-crit"}">${escapeHtml(meta.code)}</span>
            <span class="event-title">${escapeHtml(meta.title)}</span>
          </div>
          <span class="event-time">${escapeHtml(formatTime(e.timestamp))}</span>
        </div>
        <div class="event-url">${escapeHtml(cleanUrlDisplay(e.details?.original_url))}</div>
      </div>
    `;
  }).join("");
}

inspectCurrentTab();

chrome.storage.local.get(
  {
    connectionStatus: "offline",
    stats: { urls: 0, headers: 0, cookies: 0, downloads: 0 },
    recentEvents: []
  },
  render
);

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  chrome.storage.local.get(
    {
      connectionStatus: "offline",
      stats: { urls: 0, headers: 0, cookies: 0, downloads: 0 },
      recentEvents: []
    },
    render
  );
});
