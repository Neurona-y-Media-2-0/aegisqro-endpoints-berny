const params = new URLSearchParams(window.location.search);

const SCRIPT_NAMES = {
  Cyrillic: "Cirílico (IDN Homograph)",
  Greek: "Griego (IDN Homograph)",
  Mixed: "Alfabeto Mixto",
  UserinfoSpoof: "Suplantación por @ en URL",
  SubdomainSpoof: "Suplantación por subdominio",
  DataURI: "Formulario oculto en Data URI",
  PolicyBlock: "Lista Negra Corporativa (Sitio Bloqueado)"
};

const rawScore = Number(params.get("score") || 0);
const pct = rawScore <= 1 ? `${Math.round(rawScore * 100)}%` : `${Math.round(rawScore)}%`;
const rawScript = params.get("script") || "-";
const reason = params.get("reason");

if (reason) {
  document.getElementById("desc").textContent = `${reason} No necesitas hacer nada más, solo sal de esta pestaña.`;
}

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
