function render(data) {
  const badge = document.getElementById("connBadge");
  const isOnline = data.connectionStatus === "online";
  badge.textContent = isOnline ? "AWS En Línea" : "Modo Local";
  badge.className = `badge ${isOnline ? "online" : "offline"}`;
  document.getElementById("endpointText").textContent = data.activeEndpoint || "54.146.211.248";

  const stats = data.stats || { urls: 0, headers: 0, cookies: 0, downloads: 0 };
  document.getElementById("statUrls").textContent = stats.urls || 0;
  document.getElementById("statHeaders").textContent = stats.headers || 0;
  document.getElementById("statCookies").textContent = stats.cookies || 0;
  document.getElementById("statDownloads").textContent = stats.downloads || 0;

  const container = document.getElementById("events");
  const events = data.recentEvents || [];
  container.innerHTML = events.length
    ? events.map((e) => `
        <div class="evt">
          <div class="evt-type">${e.event_type}</div>
          <div>${e.details?.original_url || "-"}</div>
          <div class="evt-meta">${e.details?.action_taken || "BLOCKED"} • ${e.timestamp || ""}</div>
        </div>
      `).join("")
    : "<div style='color:#64748b'>Sin eventos bloqueados.</div>";
}

chrome.storage.local.get(
  {
    connectionStatus: "offline",
    activeEndpoint: "http://54.146.211.248/v1",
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
      activeEndpoint: "http://54.146.211.248/v1",
      stats: { urls: 0, headers: 0, cookies: 0, downloads: 0 },
      recentEvents: []
    },
    render
  );
});
