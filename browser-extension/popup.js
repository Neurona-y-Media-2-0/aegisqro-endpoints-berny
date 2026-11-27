const EVENT_LABELS = {
  HOMOGRAPH_BLOCKED: { title: "Suplantación de Dominio Bloqueada", level: "danger", icon: "!" },
  DANGEROUS_DOWNLOAD_BLOCKED: { title: "Ejecutable Peligroso Retenido", level: "danger", icon: "↓" },
  INSECURE_HEADER_DETECTED: { title: "Header de Sesión Sin Cifrado", level: "warn", icon: "⚡" },
  INSECURE_COOKIE_DETECTED: { title: "Cookie Expuesta Detectada", level: "warn", icon: "🍪" }
};

function formatTime(iso) {
  if (!iso) return "Ahora";
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit" });
  } catch (_) {
    return "Ahora";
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
  const scriptTag = document.getElementById("tagScript");
  const heroIcon = document.getElementById("heroIcon");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) {
      domainEl.textContent = "Pestaña del Sistema";
      verdictEl.textContent = "Sin tráfico externo en esta vista";
      return;
    }

    if (tab.url.includes("blocked.html")) {
      const params = new URL(tab.url).searchParams;
      const blockedOrig = params.get("url") || "Sitio Bloqueado";
      const script = params.get("script") || "Cyrillic";
      domainEl.textContent = cleanUrlDisplay(blockedOrig);
      verdictEl.textContent = "Amenaza homógrafa neutralizada a tiempo";
      scriptTag.textContent = `Alfabeto ${script}`;
      scriptTag.className = "tag warn";
      heroIcon.className = "shield-ring danger";
      return;
    }

    if (!tab.url.startsWith("http://") && !tab.url.startsWith("https://")) {
      domainEl.textContent = "Navegador Protegido";
      verdictEl.textContent = "Inspección Zero-Trust en espera de navegación";
      return;
    }

    const u = new URL(tab.url);
    const host = u.hostname;
    const hasCyrillic = /[\u0400-\u052F]/.test(host);
    const hasGreek = /[\u0370-\u03FF\u1F00-\u1FFF]/.test(host);

    domainEl.textContent = host;
    if (hasCyrillic || hasGreek) {
      verdictEl.textContent = "Caracteres internacionales detectados";
      scriptTag.textContent = hasCyrillic ? "Alfabeto Cirílico" : "Alfabeto Griego";
      scriptTag.className = "tag warn";
      heroIcon.className = "shield-ring danger";
    } else {
      verdictEl.textContent = u.protocol === "https:"
        ? "Dominio auténtico • Conexión cifrada"
        : "Dominio auténtico • Conexión HTTP estándar";
      scriptTag.textContent = "Alfabeto Latino";
      scriptTag.className = "tag safe";
      heroIcon.className = "shield-ring";
    }
  } catch (_) {
    domainEl.textContent = "Protección Activa";
    verdictEl.textContent = "Monitoreando navegación en tiempo real";
  }
}

function render(data) {
  const dot = document.getElementById("connDot");
  const text = document.getElementById("connText");
  const isOnline = data.connectionStatus === "online";

  dot.className = isOnline ? "dot" : "dot standby";
  text.textContent = isOnline ? "SOC Sincronizado" : "Protección Activa";

  const stats = data.stats || { urls: 0, headers: 0, cookies: 0, downloads: 0 };
  document.getElementById("statUrls").textContent = stats.urls || 0;
  document.getElementById("statHeaders").textContent = stats.headers || 0;
  document.getElementById("statCookies").textContent = stats.cookies || 0;
  document.getElementById("statDownloads").textContent = stats.downloads || 0;

  const container = document.getElementById("events");
  const events = data.recentEvents || [];

  if (!events.length) {
    container.innerHTML = `
      <div class="empty-state">
        <strong>Sin amenazas detectadas</strong>
        Tu navegación, cookies y descargas están limpias.
      </div>
    `;
    return;
  }

  container.innerHTML = events.map((e) => {
    const meta = EVENT_LABELS[e.event_type] || {
      title: e.event_type,
      level: "danger",
      icon: "!"
    };
    return `
      <div class="event-row">
        <div class="event-icon ${meta.level === "warn" ? "warn" : ""}">${meta.icon}</div>
        <div class="event-body">
          <div class="event-title">${meta.title}</div>
          <div class="event-sub">${cleanUrlDisplay(e.details?.original_url)}</div>
        </div>
        <div class="event-time">${formatTime(e.timestamp)}</div>
      </div>
    `;
  }).join("");
}

inspectCurrentTab();

chrome.storage.local.get(
  {
    connectionStatus: "online",
    stats: { urls: 0, headers: 0, cookies: 0, downloads: 0 },
    recentEvents: []
  },
  render
);

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  chrome.storage.local.get(
    {
      connectionStatus: "online",
      stats: { urls: 0, headers: 0, cookies: 0, downloads: 0 },
      recentEvents: []
    },
    render
  );
});
