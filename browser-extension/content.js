// Secondary guard at document_start; primary interception runs in background.js
(() => {
  const url = window.location.href;
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;
  if (/[\u0400-\u052F\u0370-\u03FF]/.test(window.location.hostname)) {
    chrome.runtime?.sendMessage?.({ type: "AEGIS_SUSPICIOUS_HOST", url });
  }
})();
