#!/usr/bin/env node
/**
 * AegisQRO — Local Mock AWS Core & Live Phishing/Sandbox Demo Harness
 * Allows Berny to test both the Chrome Extension (POST /v1/telemetry/browser)
 * and the Windows Sandbox Agent (POST /v1/sandbox/windows) independently of Xotla's EC2.
 */
const http = require('http');

const PORT = Number(process.env.AEGIS_MOCK_PORT || 8080);
const events = [];

function parseBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      try { resolve(JSON.parse(raw)); } catch { resolve({ raw }); }
    });
  });
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  if (req.method === 'POST' && (req.url === '/v1/telemetry/browser' || req.url === '/telemetry/browser')) {
    const body = await parseBody(req);
    events.push({ route: '/telemetry/browser', received_at: new Date().toISOString(), payload: body });
    console.log('\n[AWS MOCK] 🛑 EVENTO EXTENSIÓN WEB RECIBIDO (POST /telemetry/browser):');
    console.log(JSON.stringify(body, null, 2));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', event_ingested: true, current_risk_score: 0.65 }));
  }

  if (req.method === 'POST' && (req.url === '/v1/sandbox/windows' || req.url === '/sandbox/windows')) {
    const body = await parseBody(req);
    events.push({ route: '/sandbox/windows', received_at: new Date().toISOString(), payload: body });
    console.log('\n[AWS MOCK] ☣️ REPORTE WINDOWS SANDBOX RECIBIDO (POST /sandbox/windows):');
    console.log(JSON.stringify(body, null, 2));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', sandbox_ingested: true, current_risk_score: 0.88, risk_level: 'CRITICAL' }));
  }

  if (req.method === 'GET' && (req.url === '/v1/events' || req.url === '/events')) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ count: events.length, events }, null, 2));
  }

  // Escena 1 & 2 del Guion de Demo (Simulador de Correo SAT / Banco para el Jurado)
  if (req.method === 'GET' && req.url === '/demo-phishing') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Bandeja de Entrada — Contabilidad (emp_042)</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; }
    .card { max-width: 720px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.5rem; }
    .badge { background: #dc2626; color: white; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: bold; }
    a.btn { display: inline-block; margin-top: 1rem; margin-right: 1rem; padding: 10px 16px; border-radius: 8px; text-decoration: none; font-weight: 600; }
    .btn-phish { background: #2563eb; color: white; }
    .btn-exe { background: #d97706; color: white; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">URGENTE — BUZÓN TRIBUTARIO / SOPORTE CORPORATIVO</span>
    <h2>Notificación de Facturación y Acceso Corporativo</h2>
    <p>Estimado colaborador de <strong>Contabilidad (emp_042)</strong>:</p>
    <p>Se detectó una discrepancia fiscal en el cierre mensual. Verifique su cuenta corporativa o descargue el comprobante ejecutable adjunto:</p>
    <div>
      <a class="btn btn-phish" href="https://\u0430pple-support.com/login">1. Iniciar Sesión en Portal (Homógrafo Cirílico: аpple-support.com)</a>
      <a class="btn btn-exe" href="/factura_noviembre.exe" download="factura_noviembre.exe">2. Descargar factura_noviembre.exe</a>
    </div>
  </div>
</body>
</html>`);
  }

  if (req.method === 'GET' && req.url === '/factura_noviembre.exe') {
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': 'attachment; filename="factura_noviembre.exe"'
    });
    return res.end('MZ-SIMULATED-MALICIOUS-PAYLOAD-POWERSHELL-ENC-185.220.101.4');
  }

  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ service: 'AegisQRO Mock AWS API', endpoints: ['/v1/telemetry/browser', '/v1/sandbox/windows', '/v1/events', '/demo-phishing'] }));
});

server.listen(PORT, () => {
  console.log(`🛡️ AegisQRO Mock AWS Server & Demo Harness escuchando en http://127.0.0.1:${PORT}`);
});
