#!/usr/bin/env node
/**
 * Apolo — Verificación End-to-End de los entregables de Berny:
 * 1) Motor Rust compilado a WebAssembly (browser-extension/apolo_browser_wasm.wasm)
 * 2) Agente de Windows Sandbox en Rust (apolo-windows-agent --demo)
 * 3) Recepción de ambos JSON exactos en el servidor Mock AWS (/v1/telemetry/browser y /v1/sandbox/windows)
 */
const fs = require('fs');
const path = require('path');
const { execFileSync, spawn } = require('child_process');

async function run() {
  const srv = spawn(process.execPath, [path.join(__dirname, 'mock-aws-server.js')], {
    stdio: 'inherit'
  });

  await new Promise((r) => setTimeout(r, 800));

  try {
    // 1. Prueba real del binario WebAssembly compilado desde Rust
    const wasmBytes = fs.readFileSync(path.join(__dirname, 'browser-extension', 'apolo_browser_wasm.wasm'));
    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    const { memory, alloc, dealloc, analyze_url_wasm } = instance.exports;

    const testUrl = 'https://\u0430pple-support.com/login'; // 'а' cirílica
    const urlBuf = Buffer.from(testUrl, 'utf8');
    const inPtr = alloc(urlBuf.length);
    new Uint8Array(memory.buffer, inPtr, urlBuf.length).set(urlBuf);
    const outLenPtr = alloc(4);

    const outPtr = analyze_url_wasm(inPtr, urlBuf.length, outLenPtr);
    const outLen = new DataView(memory.buffer).getUint32(outLenPtr, true);
    const jsonStr = Buffer.from(memory.buffer, outPtr, outLen).toString('utf8');

    dealloc(inPtr, urlBuf.length);
    dealloc(outLenPtr, 4);
    dealloc(outPtr, outLen);

    const browserEvent = JSON.parse(jsonStr);
    browserEvent.timestamp = '2026-11-27T14:32:00Z';

    const resBrowser = await fetch('http://127.0.0.1:8080/v1/telemetry/browser', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': 'aegis-qro-team-token-2026' },
      body: JSON.stringify(browserEvent)
    });
    if (resBrowser.status !== 200) throw new Error(`Fallo POST /telemetry/browser: ${resBrowser.status}`);

    // 2. Prueba real del Agente Windows Sandbox en Rust (--demo)
    execFileSync('cargo', ['run', '--quiet', '-p', 'apolo-windows-agent', '--', '--demo'], {
      cwd: __dirname,
      env: { ...process.env, APOLO_API_URL: 'http://127.0.0.1:8080/v1' },
      stdio: 'inherit'
    });

    // 3. Verificación de los contratos almacenados en Mock AWS
    const resEvents = await fetch('http://127.0.0.1:8080/v1/events');
    const data = await resEvents.json();

    if (data.count !== 2) {
      throw new Error(`Se esperaban 2 eventos en Mock AWS, se recibieron ${data.count}`);
    }
    console.log('\n✅ VERIFICACIÓN E2E EXITOSA: 2/2 contratos JSON validados (Wasm Browser Extension + Windows Sandbox Agent).');
  } finally {
    srv.kill();
  }
}

run().catch((err) => {
  console.error('❌ Error en verificación E2E:', err);
  process.exit(1);
});
