(() => {
  const url = window.location.href;
  if (url.startsWith("http://") || url.startsWith("https://")) {
    // location.hostname llega en punycode (xn--); background.js lo decodifica y decide
    const host = window.location.hostname;
    if (/[\u0400-\u052F\u0370-\u03FF]/.test(host) || host.split(".").some((l) => l.startsWith("xn--"))) {
      chrome.runtime?.sendMessage?.({ type: "AEGIS_SUSPICIOUS_HOST", url });
    }
  }

  const CLICKFIX_CMD_RE = /\b(powershell|pwsh|cmd\.exe|cmd\s+\/c|mshta|rundll32|certutil|bitsadmin|regsvr32|msiexec|wscript|cscript|invoke-webrequest|invoke-expression|iex\s*\(|-enc\b|-encodedcommand|curl\s+.*\|\s*(sh|bash|pwsh))\b/i;
  const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

  let alarmHost = null;
  let lastAlarmAt = 0;

  function showInPageAlarm(title, message) {
    const now = Date.now();
    if (now - lastAlarmAt < 1500 && alarmHost && alarmHost.isConnected) return;
    lastAlarmAt = now;

    if (!alarmHost || !alarmHost.isConnected) {
      alarmHost = document.createElement("div");
      alarmHost.id = "aegisqro-alarm-host";
      alarmHost.style.cssText = "all:initial;position:fixed;top:12px;left:16px;right:16px;z-index:2147483647;";
      const shadow = alarmHost.attachShadow({ mode: "closed" });

      const style = document.createElement("style");
      style.textContent = `
        .bar {
          font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Inter', 'Segoe UI', sans-serif;
          max-width: 760px;
          margin: 0 auto;
          background: #141518;
          color: #FFFFFF;
          border: 1px solid rgba(218, 41, 28, 0.55);
          border-radius: 14px;
          padding: 12px 16px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 16px;
          box-shadow: 0 10px 28px rgba(0, 0, 0, 0.28);
          font-size: 13px;
          line-height: 1.4;
          -webkit-font-smoothing: antialiased;
        }
        .left {
          display: flex;
          align-items: center;
          gap: 12px;
          min-width: 0;
        }
        .badge {
          background: #DA291C;
          color: #FFFFFF;
          font-size: 10px;
          font-weight: 700;
          letter-spacing: 0.04em;
          padding: 3px 8px;
          border-radius: 6px;
          flex-shrink: 0;
          text-transform: uppercase;
        }
        .copy {
          min-width: 0;
        }
        .title {
          font-weight: 600;
          color: #FFFFFF;
          font-size: 13px;
        }
        .msg {
          color: #D1D5DB;
          font-size: 12px;
          margin-top: 2px;
        }
        .actions {
          display: flex;
          align-items: center;
          gap: 8px;
          flex-shrink: 0;
        }
        button {
          appearance: none;
          border-radius: 8px;
          padding: 7px 14px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          border: none;
          font-family: inherit;
        }
        .btn-leave {
          background: #DA291C;
          color: #FFFFFF;
        }
        .btn-leave:hover {
          background: #C6251B;
        }
        .btn-dismiss {
          background: transparent;
          color: #D1D5DB;
          border: 1px solid #4B5563;
        }
        .btn-dismiss:hover {
          color: #FFFFFF;
          border-color: #9CA3AF;
        }
      `;

      const bar = document.createElement("div");
      bar.className = "bar";
      bar.setAttribute("role", "alert");

      const left = document.createElement("div");
      left.className = "left";

      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "AegisQRO Alerta";

      const copy = document.createElement("div");
      copy.className = "copy";

      const titleEl = document.createElement("div");
      titleEl.className = "title";
      const msgEl = document.createElement("div");
      msgEl.className = "msg";

      copy.appendChild(titleEl);
      copy.appendChild(msgEl);
      left.appendChild(badge);
      left.appendChild(copy);

      const actions = document.createElement("div");
      actions.className = "actions";

      const leaveBtn = document.createElement("button");
      leaveBtn.type = "button";
      leaveBtn.className = "btn-leave";
      leaveBtn.textContent = "Salir de esta página";
      leaveBtn.addEventListener("click", () => {
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = "about:blank";
        }
      });

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "btn-dismiss";
      dismissBtn.textContent = "Cerrar aviso";
      dismissBtn.addEventListener("click", () => {
        alarmHost.remove();
      });

      actions.appendChild(leaveBtn);
      actions.appendChild(dismissBtn);

      bar.appendChild(left);
      bar.appendChild(actions);

      shadow.appendChild(style);
      shadow.appendChild(bar);
      alarmHost._titleEl = titleEl;
      alarmHost._msgEl = msgEl;

      const mount = document.documentElement || document.body;
      if (mount) mount.appendChild(alarmHost);
    }

    if (alarmHost._titleEl) alarmHost._titleEl.textContent = title;
    if (alarmHost._msgEl) alarmHost._msgEl.textContent = message;
  }

  function reportContentThreat(eventType, detailUrl, scriptLabel, friendlyTitle, friendlyMessage, indicator) {
    showInPageAlarm(friendlyTitle, friendlyMessage);
    try {
      chrome.runtime?.sendMessage?.({
        type: "AEGIS_CONTENT_THREAT",
        eventType,
        url: detailUrl || window.location.href,
        scriptLabel,
        indicator,
        friendlyTitle,
        friendlyMessage
      });
    } catch (_) {}
  }

  // 1. Anti-ClickFix / Anti-Pastejacking: intercepta copia de comandos ejecutables maliciosos
  document.addEventListener(
    "copy",
    (e) => {
      try {
        const selected = window.getSelection ? window.getSelection().toString() : "";
        const clipText = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
        const text = `${selected}\n${clipText}`.trim();
        if (text && CLICKFIX_CMD_RE.test(text)) {
          if (e.clipboardData) {
            e.clipboardData.setData("text/plain", "[Bloqueado por AegisQRO]");
          }
          e.preventDefault();
          e.stopImmediatePropagation();
          reportContentThreat(
            "CLIPBOARD_HIJACK_BLOCKED",
            window.location.href,
            "Clipboard",
            "Comando malicioso bloqueado",
            "Peligro bloqueado: esta página intentó copiar un comando malicioso para infectar tu equipo."
          );
        }
      } catch (_) {}
    },
    true
  );

  // 2. Protección Anti-Robo de Contraseñas
  function getRootDomain(hostname) {
    const parts = (hostname || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    return parts.slice(-2).join(".");
  }

  function evaluatePasswordRisk(form) {
    const host = window.location.hostname;
    const isLocalhost = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
    const isInsecureHttp = window.location.protocol === "http:" && !isLocalhost;
    const isDirectIp = IPV4_RE.test(host) && !isLocalhost;

    if (isInsecureHttp || isDirectIp) {
      return {
        risky: true,
        target: window.location.href,
        reason: "Alerta de seguridad: No escribas tu contraseña aquí. Esta página no es segura o intenta enviar tus claves a un tercero."
      };
    }

    if (form) {
      const rawAction = (form.getAttribute("action") || "").trim();
      const lowerAction = rawAction.toLowerCase();
      if (lowerAction.startsWith("mailto:") || lowerAction.startsWith("javascript:") || lowerAction.startsWith("data:")) {
        return {
          risky: true,
          target: rawAction,
          reason: "Alerta de seguridad: No escribas tu contraseña aquí. Esta página no es segura o intenta enviar tus claves a un tercero."
        };
      }
      if (rawAction) {
        try {
          const actionUrl = new URL(rawAction, window.location.href);
          if (getRootDomain(actionUrl.hostname) !== getRootDomain(host)) {
            return {
              risky: true,
              target: actionUrl.href,
              reason: "Alerta de seguridad: No escribas tu contraseña aquí. Esta página no es segura o intenta enviar tus claves a un tercero."
            };
          }
        } catch (_) {}
      }
    }

    return { risky: false };
  }

  let warnedPasswordOnPage = false;

  document.addEventListener(
    "focusin",
    (e) => {
      const target = e.target;
      if (!(target instanceof HTMLInputElement)) return;
      if (target.type !== "password") return;
      const check = evaluatePasswordRisk(target.form);
      if (check.risky && !warnedPasswordOnPage) {
        warnedPasswordOnPage = true;
        reportContentThreat(
          "CREDENTIAL_EXPOSURE_BLOCKED",
          check.target,
          "PasswordForm",
          "Sitio inseguro para contraseñas",
          check.reason
        );
      }
    },
    true
  );

  document.addEventListener(
    "submit",
    (e) => {
      const form = e.target;
      if (!(form instanceof HTMLFormElement)) return;
      const hasPassword = Boolean(form.querySelector('input[type="password"]'));
      if (!hasPassword) return;

      const check = evaluatePasswordRisk(form);
      if (check.risky) {
        e.preventDefault();
        e.stopImmediatePropagation();
        reportContentThreat(
          "CREDENTIAL_EXPOSURE_BLOCKED",
          check.target,
          "PasswordForm",
          "Envío de contraseña bloqueado",
          check.reason
        );
      }
    },
    true
  );

  // 3. Detección de firma EICAR en archivos de texto plano abiertos inline
  function checkEicarPlainText() {
    if (document.contentType !== "text/plain") return;
    const bodyText = (document.body && document.body.textContent) || "";
    if (bodyText.includes("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")) {
      chrome.runtime?.sendMessage?.({ type: "AEGIS_EICAR_BLOCKED", url: window.location.href });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", checkEicarPlainText, { once: true });
  } else {
    checkEicarPlainText();
  }

  // 4. Receptor de alarmas desde background.js
  chrome.runtime?.onMessage?.addListener((msg) => {
    if (msg && msg.type === "AEGIS_SHOW_ALARM") {
      showInPageAlarm(
        msg.title || "Alerta de Seguridad AegisQRO",
        msg.message || "Se detuvo una actividad peligrosa para proteger tu equipo."
      );
    }
  });
})();
