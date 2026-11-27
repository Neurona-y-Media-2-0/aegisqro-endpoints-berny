const ICON_SHIELD_OK = `
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter">
    <path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/>
    <path d="M9 12l2 2 4-4"/>
  </svg>
`;

const ICON_SHIELD_ALERT = `
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter">
    <path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/>
    <line x1="12" y1="8" x2="12" y2="13"/>
    <line x1="12" y1="16" x2="12.01" y2="16"/>
  </svg>
`;

let currentTabUnsafe = false;

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDateTime(iso) {
  if (!iso) return "--:--";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "--:--";
    const day = String(d.getDate()).padStart(2, "0");
    const mon = String(d.getMonth() + 1).padStart(2, "0");
    const time = d.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit", hour12: false });
    return `${day}/${mon} ${time}`;
  } catch (_) {
    return "--:--";
  }
}

function cleanTarget(raw) {
  if (!raw) return "";
  try {
    const u = new URL(raw);
    return u.hostname + (u.pathname && u.pathname !== "/" ? u.pathname : "");
  } catch (_) {
    return raw;
  }
}

function render(alertLog) {
  const logs = Array.isArray(alertLog) ? alertLog : [];
  const unreadCount = logs.filter((a) => a.unread).length;
  const isDanger = unreadCount > 0 || currentTabUnsafe;

  const topbar = document.getElementById("topbar");
  const headerShield = document.getElementById("headerShield");
  const dot = document.getElementById("connDot");
  const connText = document.getElementById("connText");
  const card = document.getElementById("statusCard");
  const icon = document.getElementById("statusIcon");
  const title = document.getElementById("statusTitle");
  const desc = document.getElementById("statusDesc");
  const ackBtn = document.getElementById("ackAlertsBtn");
  const logCount = document.getElementById("logCount");
  const clearLogBtn = document.getElementById("clearLogBtn");
  const alertsList = document.getElementById("alertsList");

  if (isDanger) {
    topbar.className = "topbar danger";
    headerShield.src = "icon-alert-32.png";
    dot.className = "dot alert";
    connText.textContent = "ATENCIÓN REQUERIDA";
    card.className = "status-card danger";
    icon.innerHTML = ICON_SHIELD_ALERT;
    title.textContent = "Atención requerida";
    desc.textContent = unreadCount > 0
      ? `Detectamos ${unreadCount} ${unreadCount === 1 ? "amenaza reciente" : "amenazas recientes"} que ${unreadCount === 1 ? "requiere" : "requieren"} tu revisión.`
      : "La pestaña actual presenta un riesgo bloqueado. Sal de esta página o márcala como revisada.";
    ackBtn.style.display = "block";
  } else {
    topbar.className = "topbar";
    headerShield.src = "icon-safe-32.png";
    dot.className = "dot";
    connText.textContent = "ENTORNO SEGURO";
    card.className = "status-card";
    icon.innerHTML = ICON_SHIELD_OK;
    title.textContent = "Entorno seguro";
    desc.textContent = "Tu navegador está protegido. El escudo cambiará a rojo si detectamos algún peligro.";
    ackBtn.style.display = "none";
  }

  logCount.textContent = String(logs.length);
  clearLogBtn.style.display = logs.length > 0 ? "inline" : "none";

  if (logs.length === 0) {
    alertsList.innerHTML = `<div class="empty-log">Aún no se han registrado alertas de seguridad.</div>`;
    return;
  }

  alertsList.innerHTML = logs.map((a) => {
    const isUnread = Boolean(a.unread);
    const targetText = cleanTarget(a.target);
    return `
      <div class="alert-row ${isUnread ? "unread" : ""}">
        <div class="alert-top">
          <div class="alert-title-wrap">
            <span class="state-tag ${isUnread ? "tag-new" : "tag-read"}">${isUnread ? "NUEVA" : "REVISADA"}</span>
            <span class="alert-title">${escapeHtml(a.title || "Amenaza bloqueada")}</span>
          </div>
          <span class="alert-time">${escapeHtml(formatDateTime(a.timestamp))}</span>
        </div>
        ${targetText ? `<div class="alert-target">${escapeHtml(targetText)}</div>` : ""}
        <div class="alert-msg">${escapeHtml(a.message || "")}</div>
      </div>
    `;
  }).join("");
}

function refresh() {
  chrome.runtime.sendMessage({ type: "AEGIS_GET_TAB_STATE" }, (res) => {
    currentTabUnsafe = Boolean(res && res.isTabUnsafe);
    chrome.storage.local.get({ alertLog: [] }, (data) => {
      render(data.alertLog);
    });
  });
}

document.getElementById("ackAlertsBtn")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "AEGIS_ACK_ALERTS" }, () => {
    currentTabUnsafe = false;
    refresh();
  });
});

document.getElementById("clearLogBtn")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "AEGIS_CLEAR_LOG" }, () => {
    currentTabUnsafe = false;
    refresh();
  });
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.alertLog) return;
  render(changes.alertLog.newValue || []);
});

refresh();
