chrome.storage.local.get(
  { apiBase: "http://127.0.0.1:8080/v1", apiKey: "aegisqro-team-key", recentEvents: [] },
  (data) => {
    document.getElementById("apiBase").value = data.apiBase;
    document.getElementById("apiKey").value = data.apiKey;
    const container = document.getElementById("events");
    container.innerHTML = data.recentEvents.length
      ? data.recentEvents.map((e) => `<div class="evt"><strong>${e.event_type}</strong><br/>${e.details.original_url}</div>`).join("")
      : "<div style='color:#64748b'>Sin eventos bloqueados.</div>";
  }
);
document.getElementById("save").addEventListener("click", () => {
  chrome.storage.local.set({
    apiBase: document.getElementById("apiBase").value.trim(),
    apiKey: document.getElementById("apiKey").value.trim()
  });
});
