// browser-extension/popup.js
const API_BASES = [
  "http://54.146.211.248:8080",
  "http://127.0.0.1:8080"
];

const ICON_SHIELD_OK = `
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/>
    <path d="M9 12l2 2 4-4"/>
  </svg>
`;

const ICON_SHIELD_ALERT = `
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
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

function showLoginError(msg) {
  const el = document.getElementById("loginError");
  if (!el) return;
  el.textContent = msg;
  el.style.display = msg ? "block" : "none";
}

async function getOrCreateBrowserDeviceId() {
  let { installId } = await chrome.storage.local.get({ installId: null });
  if (!installId) {
    installId = crypto.randomUUID();
    await chrome.storage.local.set({ installId });
  }
  const hex = installId.replace(/-/g, "").toLowerCase().slice(0, 8);
  return `dev_qro_${hex}`;
}

async function authenticateAndActivate() {
  showLoginError("");
  const accountInput = (document.getElementById("loginAccount")?.value || "").trim();
  const passwordInput = (document.getElementById("loginPassword")?.value || "").trim();
  const tokenInput = (document.getElementById("loginToken")?.value || "").trim();
  const groupInput = (document.getElementById("loginGroup")?.value || "Contabilidad").trim();

  if (!tokenInput && (!accountInput || !passwordInput)) {
    showLoginError("Ingresa un Token activo o tu Cuenta + Contrasena.");
    return;
  }

  const btn = document.getElementById("loginBtn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Verificando con servidor...";
  }

  try {
    const browserDeviceId = await getOrCreateBrowserDeviceId();

    for (const base of API_BASES) {
      try {
        if (tokenInput) {
          const bindResp = await fetch(`${base}/v1/enterprise/tokens/bind`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              token_id: tokenInput,
              device_id: browserDeviceId,
              employee_id: groupInput || null,
              client_label: "Brave Extension",
              platform: "browser"
            }),
            signal: AbortSignal.timeout(4500)
          });

          const bindData = await bindResp.json().catch(() => ({}));
          if (!bindResp.ok) {
            if (bindResp.status === 404) continue;
            showLoginError(bindData.error || "El token ingresado no existe o ya llego a su limite de dispositivos.");
            return;
          }

          const boundTok = bindData.token || {};
          const ownerAcc = bindData.enterprise_account || {};
          const session = {
            authenticated: true,
            accountEmail: accountInput || ownerAcc.master_account_email || "Cuenta Empresarial",
            companyName: ownerAcc.company_name || "Apolo Enterprise",
            tokenId: boundTok.token_id || tokenInput,
            deviceId: browserDeviceId,
            group: boundTok.assigned_employee_id || groupInput || "Contabilidad",
            clientLabel: boundTok.client_label || "Brave Extension",
            loggedInAt: new Date().toISOString()
          };
          await chrome.storage.local.set({ authSession: session });
          chrome.runtime.sendMessage({ type: "APOLO_AUTH_UPDATED" });
          refresh();
          return;
        }

        const entResp = await fetch(`${base}/v1/enterprise`, {
          signal: AbortSignal.timeout(4500)
        });
        if (!entResp.ok) continue;
        const entData = await entResp.json();
        const allAccounts = Array.isArray(entData.accounts) ? entData.accounts : [];
        const defaultAcc = entData.enterprise_account || allAccounts[0] || {};
        const clientTokens = Array.isArray(entData.client_tokens) ? entData.client_tokens : [];

        let matchedAcc = null;
        let assignedTok = null;

        try {
          const adminRes = await fetch(`${base}/admin/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              usuario: accountInput,
              password: passwordInput,
              device_id: browserDeviceId,
              employee_id: groupInput || "Contabilidad",
              client_label: `Brave Extension (${accountInput})`,
              platform: "browser"
            }),
            signal: AbortSignal.timeout(4000)
          });
          if (adminRes.ok) {
            const loginData = await adminRes.json();
            matchedAcc = loginData.enterprise_account || defaultAcc;
            assignedTok = loginData.assigned_token || null;
          }
        } catch (_) {}

        if (!matchedAcc) {
          showLoginError("Correo o contrasena incorrectos.");
          return;
        }

        if (!assignedTok) {
          assignedTok = clientTokens.find(
            (t) =>
              t.company_id === matchedAcc.company_id &&
              (t.status === "ACTIVE" || t.status === "AVAILABLE") &&
              Number(t.used_devices_count || 0) < Number(t.max_devices || 2)
          );
        }

        if (assignedTok && assignedTok.token_id) {
          const bindResp = await fetch(`${base}/v1/enterprise/tokens/bind`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              token_id: assignedTok.token_id,
              device_id: browserDeviceId,
              employee_id: groupInput || "Contabilidad",
              client_label: `Brave Extension (${accountInput})`,
              platform: "browser"
            }),
            signal: AbortSignal.timeout(4500)
          });
          if (bindResp.ok) {
            const bindData = await bindResp.json();
            assignedTok = bindData.token || assignedTok;
          }
        } else {
          const issueRes = await fetch(`${base}/v1/enterprise/tokens/issue`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              company_id: matchedAcc.company_id,
              employee_id: groupInput || "Contabilidad",
              device_id: browserDeviceId,
              client_label: `Brave Extension (${accountInput})`,
              platform: "browser"
            }),
            signal: AbortSignal.timeout(4500)
          });
          const issueData = await issueRes.json();
          if (!issueRes.ok || !issueData.token) {
            showLoginError(issueData.error || "No hay tokens disponibles en la cuenta empresarial.");
            return;
          }
          assignedTok = issueData.token;
        }

        const session = {
          authenticated: true,
          accountEmail: matchedAcc.master_account_email || accountInput,
          companyName: matchedAcc.company_name || "Apolo Enterprise",
          tokenId: assignedTok.token_id,
          deviceId: browserDeviceId,
          group: assignedTok.assigned_employee_id || groupInput || "Contabilidad",
          clientLabel: assignedTok.client_label || "Brave Extension",
          loggedInAt: new Date().toISOString()
        };

        await chrome.storage.local.set({ authSession: session });
        chrome.runtime.sendMessage({ type: "APOLO_AUTH_UPDATED" });
        refresh();
        return;
      } catch (_) {}
    }

    showLoginError("No se pudo conectar con el servidor Apolo.");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Validar Token y Activar Extension";
    }
  }
}

function render(alertLog, authSession) {
  const topbar = document.getElementById("topbar");
  const headerShield = document.getElementById("headerShield");
  const dot = document.getElementById("connDot");
  const connText = document.getElementById("connText");
  const title = document.getElementById("statusTitle");
  const desc = document.getElementById("statusDesc");
  const ackBtn = document.getElementById("ackAlertsBtn");
  const loginView = document.getElementById("loginView");
  const protectedView = document.getElementById("protectedView");

  const isAuthed = Boolean(authSession && authSession.authenticated && authSession.tokenId);

  if (!isAuthed) {
    topbar.className = "topbar locked";
    headerShield.src = "icon-safe-32.png";
    dot.className = "dot locked";
    connText.textContent = "SESION REQUERIDA";
    title.textContent = "Iniciar sesion empresarial";
    desc.textContent = "Ingresa tu cuenta empresarial y tu contrasena o el token asignado para activar la proteccion.";
    ackBtn.style.display = "none";
    loginView.style.display = "block";
    protectedView.style.display = "none";
    return;
  }

  loginView.style.display = "none";
  protectedView.style.display = "block";

  document.getElementById("sessionUser").textContent =
    `${authSession.accountEmail || "Cuenta"} · ${authSession.group || "General"}`;
  document.getElementById("sessionToken").textContent =
    `Token: ${authSession.tokenId}`;

  const logs = Array.isArray(alertLog) ? alertLog : [];
  const unreadCount = logs.filter((a) => a.unread).length;
  const isDanger = unreadCount > 0 || currentTabUnsafe;

  const icon = document.getElementById("statusIcon");
  const logCount = document.getElementById("logCount");
  const clearLogBtn = document.getElementById("clearLogBtn");
  const alertsList = document.getElementById("alertsList");

  if (isDanger) {
    topbar.className = "topbar danger";
    headerShield.src = "icon-alert-32.png";
    dot.className = "dot alert";
    connText.textContent = "ATENCION REQUERIDA";
    icon.innerHTML = ICON_SHIELD_ALERT;
    title.textContent = "Atencion requerida";
    desc.textContent = unreadCount > 0
      ? `Detectamos ${unreadCount} ${unreadCount === 1 ? "amenaza reciente" : "amenazas recientes"} que ${unreadCount === 1 ? "requiere" : "requieren"} tu revision.`
      : "La pestana actual presenta un riesgo bloqueado. Sal de esta pagina o marcala como revisada.";
    ackBtn.style.display = "block";
  } else {
    topbar.className = "topbar";
    headerShield.src = "icon-safe-32.png";
    dot.className = "dot";
    connText.textContent = "ENTORNO SEGURO";
    icon.innerHTML = ICON_SHIELD_OK;
    title.textContent = "Entorno seguro";
    desc.textContent = "Tu navegador esta protegido. El escudo cambiara a rojo si detectamos algun peligro.";
    ackBtn.style.display = "none";
  }

  logCount.textContent = String(logs.length);
  clearLogBtn.style.display = logs.length > 0 ? "inline" : "none";

  if (logs.length === 0) {
    alertsList.innerHTML = `<div class="empty-log">Aun no se han registrado alertas de seguridad.</div>`;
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
  chrome.runtime.sendMessage({ type: "APOLO_GET_TAB_STATE" }, (res) => {
    currentTabUnsafe = Boolean(res && res.isTabUnsafe);
    chrome.storage.local.get({ alertLog: [], authSession: null }, (data) => {
      render(data.alertLog, data.authSession);
    });
  });
}

document.getElementById("loginBtn")?.addEventListener("click", () => {
  authenticateAndActivate();
});

document.getElementById("logoutBtn")?.addEventListener("click", async () => {
  await chrome.storage.local.set({ authSession: null });
  chrome.runtime.sendMessage({ type: "APOLO_AUTH_UPDATED" });
  refresh();
});

document.getElementById("ackAlertsBtn")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "APOLO_ACK_ALERTS" }, () => {
    currentTabUnsafe = false;
    refresh();
  });
});

document.getElementById("clearLogBtn")?.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "APOLO_CLEAR_LOG" }, () => {
    currentTabUnsafe = false;
    refresh();
  });
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.alertLog || changes.authSession) {
    refresh();
  }
});

chrome.runtime.sendMessage({ type: "AEGIS_REFRESH_POLICY" });
refresh();
