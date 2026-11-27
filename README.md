# 🛡️ AegisQRO — Endpoint Protection (Berny: Browser Wasm Extension + Windows Sandbox Agent)

**Evento:** Hackathon Ciberseguridad — BLOQUE Querétaro  
**Organización:** [Neurona-y-Media-2-0](https://github.com/Neurona-y-Media-2-0)

Repositorio exclusivo de **Berny** para la capa de **Endpoint Protection** de **AegisQRO** (`browser-wasm`, `browser-extension`, `windows-agent`, `shared`):
1. **`browser-wasm/`**: Motor en Rust compilado a WebAssembly (`wasm32-unknown-unknown`) para normalización Punycode (`idna`), detección de alfabetos mezclados (Cirílico/Griego con Latino) y distancia de Levenshtein contra dominios protegidos (`apple-support.com`, `sat.gob.mx`, `bbva.mx`, `banorte.com`, `aegisqro.internal`).
2. **`browser-extension/`**: Extensión Chrome Manifest V3 que ejecuta `aegis_browser_wasm.wasm`, bloquea ataques homógrafos con pantalla de alerta SOC, intercepta descargas peligrosas (`.exe`, `.bat`, `.ps1`, `.msi`, `.zip`) y reporta telemetría (`POST /v1/telemetry/browser`).
3. **`windows-agent/`**: Agente en Rust que vigila la carpeta `Downloads` en tiempo real (`notify`), calcula SHA-256 (`sha2`), genera configuraciones dinámicas aisladas `run_sandbox.wsb` (`<ReadOnly>true</ReadOnly>`, `<Networking>Disable</Networking>`), monitorea procesos hijos (`sysinfo`) y reporta telemetría (`POST /v1/sandbox/windows`).
4. **`shared/`**: Contratos de datos y JSON Schemas compartidos con el Core Backend de AWS.

## 🚀 Guía Rápida de Prueba y Demo

### 1. Probar Todo el Flujo End-to-End (Automático)
```powershell
cargo test --workspace
node verify-e2e.js
```

### 2. Cargar la Extensión en Chrome / Edge / Brave
1. Levanta el servidor Mock AWS + Simulador de Phishing:
   ```powershell
   node mock-aws-server.js
   ```
2. Abre `chrome://extensions/` en tu navegador.
3. Activa **Modo de desarrollador** (esquina superior derecha).
4. Haz clic en **Cargar descomprimida** (*Load unpacked*) y selecciona la carpeta `browser-extension`.
5. Abre `http://127.0.0.1:8080/demo-phishing` y haz clic en el botón de phishing homógrafo (`https://аpple-support.com/login`) o en la descarga `factura_noviembre.exe`.

### 3. Ejecutar el Agente Windows Sandbox
```powershell
# Modo Demo (crea factura_noviembre.exe, genera run_sandbox.wsb, detona/inspecciona y envía JSON a AWS):
cargo run -p aegis-windows-agent -- --demo

# Modo Vigilancia en Tiempo Real sobre la carpeta Downloads:
$env:AEGIS_API_URL = "http://127.0.0.1:8080/v1"
cargo run -p aegis-windows-agent -- --watch
```
