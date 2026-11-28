# Apolo — Endpoint Protection (AegisQRO)

**Hackathon Ciberseguridad — BLOQUE Queretaro**  
**Organizacion:** [Neurona-y-Media-2-0](https://github.com/Neurona-y-Media-2-0)

Repositorio para la capa de **Endpoint Protection** de **Apolo / AegisQRO** (`browser-extension`, `browser-wasm`, `windows-agent`, `shared`):

1. **`browser-extension/`**: Extension Manifest V3 para Google Chrome, Brave y Microsoft Edge. Implementa intercepcion preventiva de navegacion (`webNavigation.onBeforeNavigate`), bloqueo de sitios corporativos en lista negra, deteccion de ataques homografos Punycode, intercepcion de descargas peligrosas y envio de telemetria cifrada (`AEGIS-SHA256-CTR-HMAC-V1`).
2. **`browser-wasm/`**: Motor en Rust compilado a WebAssembly (`wasm32-unknown-unknown`) para normalizacion Punycode (`idna`), deteccion de alfabetos mezclados (Cirilico/Griego con Latino) y distancia de Levenshtein contra dominios protegidos.
3. **`windows-agent/`**: Agente en Rust/C# que vigila la carpeta `Downloads` en tiempo real, calcula SHA-256, genera configuraciones aisladas `run_sandbox.wsb` y reporta telemetria al servidor central.
4. **`shared/`**: Esquemas de datos y contratos de telemetria compartidos con el backend `xotla-server`.

---

## Modulos y Caracteristicas de la Extension

### Intercepcion Previa de Navegacion
- **Bloqueo por Lista Negra**: Al intentar navegar a un dominio restringido por la empresa en el portal, la extension intercepta la peticion antes de que se inicie la conexion de red y redirige inmediatamente a `blocked.html`.
- **Deteccion de Suplantacion Homografa**: Bloquea nombres de dominio que utilizan caracteres visualmente identicos de otros alfabetos (como Cirilico o Griego) para simular sitios bancarios o gubernamentales.
- **Proteccion de Portapapeles y Cookies**: Monitorea de forma no invasiva intentos de secuestro de comandos en portapapeles y cookies de sesion inseguras.

### Cifrado de Telemetria en Transito
- Cada evento enviado al servidor viaja cifrado mediante un sobre criptografico simetrico:
  - Algoritmo: `AEGIS-SHA256-CTR-HMAC-V1`
  - Campo `nonce` criptografico unico por paquete.
  - Firma `mac` HMAC-SHA256 para prevenir manipulacion en transito (MITM).

### Interfaz Popup
- **Autenticacion Corporativa**: Vinculacion mediante el token de licencia emitido por la empresa.
- **Estado de Proteccion**: Indicador visual de estado (*Activo* o *OFF*).
- **Log de Alertas**: Historial de incidentes recientes con opcion de confirmacion o limpieza.
- **Sincronizacion**: Actualizacion automatica de politicas cada minuto y bajo demanda al abrir la ventana.

---

## Guia de Instalacion y Uso

### Cargar la Extension en Chrome / Brave / Edge
1. Abre `chrome://extensions/` en el navegador.
2. Activa el **Modo de desarrollador** (esquina superior derecha).
3. Haz clic en **Cargar descomprimida** (*Load unpacked*) y selecciona la carpeta `browser-extension`.
4. Haz clic en el icono de la extension en la barra de herramientas, introduce tu token corporativo asignado en el portal (`/portal`) y pulsa **Activar Proteccion**.

### Ejecutar el Agente Windows Sandbox
```powershell
# Modo Demo (inspeccion y reporte a servidor):
cargo run -p apolo-windows-agent -- --demo

# Modo Vigilancia en Tiempo Real sobre la carpeta Downloads:
$env:APOLO_API_URL = "http://54.146.211.248:8080/v1"
cargo run -p apolo-windows-agent -- --watch
```
