const params = new URLSearchParams(window.location.search);
document.getElementById("orig").textContent = params.get("url") || "-";
document.getElementById("puny").textContent = params.get("punycode") || "-";
document.getElementById("script").textContent = params.get("script") || "-";
document.getElementById("score").textContent = params.get("score") || "-";
