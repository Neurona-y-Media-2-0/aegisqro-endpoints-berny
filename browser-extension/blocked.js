const params = new URLSearchParams(window.location.search);

const SCRIPT_NAMES = {
  Cyrillic: "Cirílico (Suplantación visual)",
  Greek: "Griego (Suplantación visual)",
  Mixed: "Alfabeto Mixto"
};

const rawScore = Number(params.get("score") || 0);
const pct = rawScore <= 1 ? `${Math.round(rawScore * 100)}%` : `${Math.round(rawScore)}%`;
const rawScript = params.get("script") || "-";

document.getElementById("orig").textContent = params.get("url") || "-";
document.getElementById("puny").textContent = params.get("punycode") || "-";
document.getElementById("script").textContent = SCRIPT_NAMES[rawScript] || rawScript;
document.getElementById("score").textContent = pct;

document.getElementById("backBtn")?.addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});
