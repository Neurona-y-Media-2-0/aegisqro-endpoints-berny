const ICON_SHIELD_OK = `
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter">
    <path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/>
    <path d="M9 12l2 2 4-4"/>
  </svg>
`;

const ICON_ALERT = `
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter">
    <path d="M12 3L2 20h20L12 3z"/>
    <line x1="12" y1="10" x2="12" y2="14"/>
    <line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>
`;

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

function render(data) {
  const alerts = data.userAlerts || [];
  const card = document.getElementById("statusCard");
  const icon = document.getElementById("statusIcon");
  const title = document.getElementById("statusTitle");
  const desc = document.getElementById("statusDesc");
  const dot = document.getElementById("connDot");
  const connText = document.getElementById("connText");
  const alertsSection = document.getElementById("alertsSection");
  const alertsList = document.getElementById("alertsList");

  if (alerts.length === 0) {
    card.className = "status-card";
    icon.innerHTML = ICON_SHIELD_OK;
    title.textContent = "Todo está en orden";
    desc.textContent = "Navega con tranquilidad. AegisQRO vigila enlaces falsos, descargas, contraseñas y portapapeles en segundo plano y solo te avisará si hay peligro.";
    dot.className = "dot";
    connText.textContent = "PROTECCIÓN ACTIVA";
    alertsSection.style.display = "none";
    alertsList.innerHTML = "";
    return;
  }

  card.className = "status-card danger";
  icon.innerHTML = ICON_ALERT;
  title.textContent = "Atención: Amenaza bloqueada";
  desc.textContent = "Detuvimos un riesgo reciente para proteger tu equipo y tus cuentas.";
  dot.className = "dot alert";
  connText.textContent = "ALERTA ACTIVA";
  alertsSection.style.display = "block";

  alertsList.innerHTML = alerts.map((a) => `
    <div class="alert-row">
      <div class="alert-top">
        <span class="alert-title">${escapeHtml(a.title || "Amenaza bloqueada")}</span>
        <span class="alert-time">${escapeHtml(formatTime(a.timestamp))}</span>
      </div>
      <div class="alert-msg">${escapeHtml(a.message || "Se detuvo una acción peligrosa.")}</div>
    </div>
  `).join("");
}

document.getElementById("clearAlertsBtn")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "AEGIS_CLEAR_ALERTS" });
});

chrome.storage.local.get({ userAlerts: [] }, render);

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.userAlerts) return;
  render({ userAlerts: changes.userAlerts.newValue || [] });
});
