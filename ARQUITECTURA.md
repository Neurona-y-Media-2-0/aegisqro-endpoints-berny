# 🛡️ AegisQRO — Plataforma Zero-Trust de Protección de Endpoints y UEBA

**Evento:** Hackathon Ciberseguridad — BLOQUE Querétaro

**Objetivo:** Proteger los dispositivos corporativos (Windows y Android) de empleados frente a phishing avanzado, malware y aplicaciones maliciosas mediante detonación aislada (*sandboxing*) y perfilado de comportamiento anómalo (UEBA) en la nube.

## 1. Visión General de la Arquitectura

El sistema opera como un **pipeline defensivo en 3 capas** impulsado por **Rust** en los componentes críticos de rendimiento y seguridad de memoria:

```
+-----------------------------------------------------------------------------------+
|                        CAPA 1 & 2: DISPOSITIVOS DEL EMPLEADO                      |
|                                                                                   |
|  [ Navegador Web ]                         [ Dispositivo Android ]                |
|   ├─ Extensión Manifest V3                  ├─ App Compañera (Kotlin)            |
|   └─ Motor Rust -> WebAssembly (Wasm)       └─ Intercepta APKs y enlaces          |
|       (Detección Punycode/Cirílico)                  │                            |
|          │                                           │                            |
|          ▼ (Descarga sospechosa)                     ▼                            |
|  [ Agente Windows (Binario Rust) ]          [ Sandbox / Analizador Android ]      |
|   ├─ Vigilancia de carpeta Downloads         ├─ Parser estático APK en Rust       |
|   ├─ Genera config dinámica (.wsb)           └─ Emulador Headless / MobSF en AWS  |
|   └─ Detonación en Windows Sandbox                   │                            |
+----------|-------------------------------------------|----------------------------+
           | HTTPS / JSON (Telemetría + Hashes)        |
           ▼                                           ▼
+-----------------------------------------------------------------------------------+
|                     CAPA 3: NÚCLEO EN AWS (INFRAESTRUCTURA CLOUD)                 |
|                                                                                   |
|  [ API Gateway / Nginx ] ──► [ Core Backend en Rust (Axum + Tokio) ]              |
|                                 │             │               │                   |
|                    ┌────────────┘             │               └────────────┐      |
|                    ▼                          ▼                            ▼      |
|           [ Amazon S3 ]             [ Inferencia ML (ONNX) ]      [ PostgreSQL ]  |
|       (Cuarentena de muestras)      (Modelo Isolation Forest)    (Eventos/Scores) |
+----------------------------------------------------------------------|------------+
                                                                       │
                                                                       ▼
                                                        [ Dashboard SOC & Alertas ]

```

### ¿Por qué este stack?

* **Rust en el núcleo y agentes:** Garantiza binarios ligeros sin dependencias pesadas en el equipo del empleado, alta concurrencia en AWS con `Tokio`/`Axum` y ejecución nativa en el navegador mediante **WebAssembly (`wasm-pack`)**.

* **Python + ONNX para Inteligencia Artificial:** Fer entrena los modelos rápidamente en Python (`scikit-learn`) y los exporta a formato **`.onnx`**. Xotla los ejecuta directamente dentro del servidor Rust usando la librería `ort` (ONNX Runtime), logrando latencia de milisegundos sin levantar microservicios extra.

## 2. Contratos de Interfaz (API & JSON Schemas)

> **Regla de oro del equipo:** Nadie espera a que el backend esté terminado para programar. Berny y Rafa envían estos JSON exactos; Xotla expone estos endpoints con *mocks* desde la Hora 2.

**Base URL:** `https://api.aegisqro.internal/v1` (o IP pública de EC2 durante el hackathon)

**Headers:** `Content-Type: application/json`, `X-API-Key: <token_equipo>`

### A. Evento de Extensión Web (`POST /telemetry/browser`)

Enviado por **Berny** cuando la extensión detecta un dominio homógrafo (cirílico/Punycode), redirección sospechosa o bloquea una descarga.

```
{
  "employee_id": "emp_042",
  "device_id": "win_qro_01",
  "timestamp": "2026-11-27T14:32:00Z",
  "event_type": "HOMOGRAPH_BLOCKED",
  "details": {
    "original_url": "https://аpple-support.com/login",
    "punycode_url": "https://xn--pple-support-97a.com/login",
    "detected_script": "Cyrillic",
    "similarity_score": 0.94,
    "action_taken": "BLOCKED"
  }
}

```

### B. Reporte de Detonación Windows Sandbox (`POST /sandbox/windows`)

Enviado por el agente **Rust de Berny** tras ejecutar un archivo sospechoso dentro de Windows Sandbox durante 15 segundos.

```
{
  "employee_id": "emp_042",
  "device_id": "win_qro_01",
  "timestamp": "2026-11-27T14:35:10Z",
  "file_info": {
    "filename": "factura_noviembre.exe",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "size_bytes": 245760
  },
  "sandbox_telemetry": {
    "execution_time_ms": 15000,
    "spawned_processes": ["cmd.exe", "powershell.exe -enc ..."],
    "modified_registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
    "network_attempts": ["185.220.101.4:443"],
    "files_created": ["C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Temp\\payload.dll"]
  },
  "verdict": "MALICIOUS",
  "threat_score": 0.91
}

```

### C. Reporte de Análisis Android (`POST /sandbox/android`)

Enviado por el módulo de **Rafa** al analizar un `.apk` o enlace sospechoso recibido en el dispositivo móvil.

```
{
  "employee_id": "emp_042",
  "device_id": "and_qro_01",
  "timestamp": "2026-11-27T14:40:00Z",
  "apk_info": {
    "package_name": "com.sat.actualizacion.fiscal",
    "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    "requested_permissions": [
      "android.permission.READ_SMS",
      "android.permission.BIND_ACCESSIBILITY_SERVICE",
      "android.permission.SYSTEM_ALERT_WINDOW"
    ],
    "suspicious_urls_in_dex": ["http://192.99.45.12/gate.php"]
  },
  "verdict": "HIGH_RISK",
  "threat_score": 0.87
}

```

### D. Perfil de Riesgo UEBA (`GET /ueba/profile/{employee_id}`)

Consumido por el **Dashboard (Pap / Xotla)** tras procesar los eventos con el modelo de **Fer**.

```
{
  "employee_id": "emp_042",
  "department": "Contabilidad",
  "baseline_risk": 0.12,
  "current_risk_score": 0.88,
  "risk_level": "CRITICAL",
  "anomalies_detected": [
    "Ejecución de PowerShell fuera del perfil del departamento de Contabilidad",
    "Intento de acceso a dominio con caracteres cirílicos",
    "Descarga de APK con permisos de Accesibilidad y lectura de SMS"
  ],
  "recommended_action": "ISOLATE_HOST_AND_REVOKE_SESSION"
}

```

## 3. División de Roles y Responsabilidades

### 1. Xotla — Infraestructura AWS & Core Backend en Rust

* **Stack:** Rust (`axum`, `tokio`, `serde`, `sqlx`, `ort` para ONNX), PostgreSQL, Amazon S3, EC2 (Ubuntu).

* **Tareas clave:**

  1. Levantar una instancia **EC2 (`t3.medium` o `t3.large`)** en AWS con Docker Compose (PostgreSQL + Backend Rust).

  2. Implementar los endpoints REST (`POST /telemetry/browser`, `POST /sandbox/windows`, `POST /sandbox/android`, `GET /ueba/profile/{id}` y `GET /events` para el dashboard).

  3. Integrar el archivo `ueba_model.onnx` entregado por Fer usando el crate `ort` para calcular el `current_risk_score` en tiempo real cada vez que entra un evento.

  4. Configurar un bucket **S3** privado para almacenar los hashes/muestras cuarentenadas.

### 2. Berny — Extensión de Navegador (Wasm) & Agente Windows Sandbox (Rust)

* **Stack:** Rust (`wasm-pack`, `tokio`, `notify`, `sysinfo`, `reqwest`), TypeScript/JavaScript (Chrome Manifest V3), Windows Sandbox nativo.

* **Tareas clave:**

  1. **Extensión Web + Rust Wasm:**

     * Compilar a WebAssembly una función en Rust que reciba una URL, la normalice a Punycode, detecte mezcla de alfabetos (ej. caracteres cirílicos o griegos mezclados con latinos) y calcule la distancia de Levenshtein contra dominios protegidos (bancos, SAT, dominio de la empresa).

     * Interceptar descargas peligrosas (`.exe`, `.bat`, `.ps1`, `.msi`, `.zip`) y enviar alerta a AWS.

  2. **Agente Windows Sandbox (Binario Rust):**

     * Vigilar la carpeta `C:\Users\<user>\Downloads` usando el crate `notify`.

     * Cuando aparece un ejecutable nuevo o sospechoso, generar dinámicamente un archivo `run_sandbox.wsb` que mapee la carpeta de cuarentena en modo *Solo Lectura* (`<ReadOnly>true</ReadOnly>`), deshabilite red (`<Networking>Disable</Networking>`) y ejecute un micro-monitor en Rust dentro de la sandbox.

     * El micro-monitor captura procesos hijos lanzados y envía el JSON de telemetría al servidor de Xotla antes de cerrar la sandbox.

### 3. Rafa — Sandbox Android & Analizador de APKs

* **Stack:** Rust (`zip`, `quick-xml`, `regex`, `reqwest`), Kotlin (App Android ligera), ADB / Emulador Android Headless (o contenedor Docker `redroid` / MobSF en AWS).

* **Tareas clave:**

  1. **Analizador Estático Ultra-Rápido en Rust:** Crear un servicio/CLI en Rust que descomprima cualquier `.apk`, extraiga permisos peligrosos (`BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, `REQUEST_INSTALL_PACKAGES`) y busque IPs/URLs hardcodeadas en los archivos `.dex`.

  2. **Flujo Móvil:** Crear una app Android sencilla en Kotlin (o flujo por ADB para la demo) donde al compartir o descargar un `.apk` o enlace sospechoso, antes de instalarlo, se envía al analizador. Si el score supera el umbral, bloquea la instalación y notifica a AWS.

  3. **Apoyo táctico:** Al terminar la integración de Android, apoyar a Berny con las pruebas de Windows Sandbox o a Xotla con las rutas del dashboard.

### 4. Fer — Datasets, Investigación y Modelo UEBA

* **Stack:** Python (`pandas`, `numpy`, `scikit-learn`, `skl2onnx`), Jupyter/Colab.

* **Tareas clave:**

  1. **Generación de Dataset Sintético Realista:** Construir un dataset tabular de comportamiento de empleados (5,000 filas) con variables clave:

     * `department_id` (TI, Finanzas, RH, Operaciones)

     * `hour_of_day` (0–23)

     * `powershell_spawned` (0/1)

     * `homograph_attempts` (conteo)

     * `sandbox_threat_score` (0.0–1.0)

     * `apk_high_risk_perms` (conteo)

     * `external_ip_connections` (conteo)

  2. **Entrenamiento y Exportación:** Entrenar un modelo **Isolation Forest** (detección de anomalías no supervisada) y calcular el puntaje de anomalía normalizado $S(x) \in [0, 1]$ mediante:

$$
S(x) = 2^{-\frac{E(h(x))}{c(n)}}
$$

3. **Entrega a Xotla:** Exportar el modelo entrenado a `ueba_model.onnx` junto con un script de validación con 5 casos de prueba (3 normales, 2 ataques) para verificar que la inferencia en Rust dé exactamente los mismos valores que en Python.

### 5. Pap — Branding, Dashboard Visual, Pitch y Coordinación

* **Stack:** React / Tailwind CSS (o HTML/JS + Chart.js conectado a la API de Xotla), Figma / Canva, Pitch Deck.

* **Tareas clave:**

  1. **Identidad y Narrativa:** Definir nombre, logo, paleta de colores (modo oscuro tipo SOC profesional) y aterrizar el impacto al ecosistema industrial y PyME de Querétaro.

  2. **Dashboard SOC en Vivo:** Construir la vista principal donde el jurado verá:

     * Mapa/Lista de empleados monitoreados y su **Score de Riesgo** en tiempo real.

     * Feed en vivo de bloqueos (Extensión Web, Windows Sandbox, Android Sandbox).

     * Panel de detalle de anomalías detectadas por el modelo UEBA.

  3. **Control de Tiempo y Demo:** Asegurar que cada bloque de trabajo cumpla las horas límite y preparar la presentación de 3 minutos + respaldo en video por si falla el Wi-Fi del evento.

## 4. Plan de Ejecución (Sprint de 24 Horas)

| Bloque Horario | Hito Principal | Entregables por Integrante | 
| ----- | ----- | ----- | 
| **Horas 0 – 3** |  |  | 

*(Cimientos)* | Repositorio, contratos JSON y esqueletos corriendo. | **Xotla:** EC2 lista + API Rust con respuestas *mock*.

**Berny:** Wasm de detección cirílica funcionando.

**Rafa:** Parser de `.apk` en Rust extrayendo permisos.

**Fer:** Dataset base y features definidas.

**Pap:** Wireframes del Dashboard y estructura del Pitch. |
| **Horas 3 – 10**

*(Core Técnico)* | Componentes individuales funcionando de forma aislada. | **Xotla:** PostgreSQL conectado + ingestión real de eventos.

**Berny:** Agente Rust lanzando `.wsb` y leyendo procesos.

**Rafa:** App Android enviando `.apk` al analizador y recibiendo veredicto.

**Fer:** Modelo Isolation Forest entrenado y exportado a `.onnx`.

**Pap:** Frontend del Dashboard conectado a los *mocks* de Xotla. |
| **Horas 10 – 16**

*(Integración)* | Flujo completo **Dispositivo** $\rightarrow$ **AWS** $\rightarrow$ **ML** $\rightarrow$ **Dashboard**. | **Xotla + Fer:** Inferencia `.onnx` corriendo dentro del backend Rust.

**Berny + Rafa:** Apuntando sus agentes a la URL real de AWS.

**Pap:** Conectando gráficas y alertas en tiempo real. |
| **Horas 16 – 21**

*(Endurecimiento)* | Pruebas de estrés, casos límite y pulido visual. | Todo el equipo ejecuta la simulación completa 5 veces seguidas. Ajuste de umbrales de alerta para evitar falsos positivos en la demo. |
| **Horas 21 – 24**

*(Pitch & Demo)* | Congelamiento de código (*Code Freeze*) y ensayo. | **Pap** lidera ensayos cronometrados (3 min exactos). Grabación de video *backup* de la demo en vivo. |

## 5. Guion de la Demo en Vivo (90 Segundos)

Para maximizar el puntaje ante los jueces del **BLOQUE**, no muestren código ni terminales vacías; ejecuten esta historia continua:

1. **Escena 1 — El anzuelo (0:00 – 0:25):**

   * *Acción:* En la laptop de prueba (rol: empleado de Contabilidad), abren un correo falso del SAT o de un banco con una URL trampa (`https://аpple-support.com` / dominio con letra cirílica).

   * *Resultado:* La extensión (motor Rust en WebAssembly) bloquea la página al instante, muestra una pantalla roja explicando el ataque homógrafo y envía la telemetría a AWS.

2. **Escena 2 — El archivo infectado en Windows y Android (0:25 – 0:55):**

   * *Acción:* Descargan un archivo `factura.exe` simulado en Windows y un `actualizacion.apk` en el celular Android.

   * *Resultado:* Windows abre automáticamente el archivo dentro de **Windows Sandbox** aislada (sin tocar el sistema real), detecta que intenta lanzar `powershell.exe`, la cierra y reporta el hash malicioso. En Android, el analizador frena la instalación del APK tras detectar permisos de lectura de SMS y accesibilidad.

3. **Escena 3 — Perfilado UEBA en AWS (0:55 – 1:30):**

   * *Acción:* Cambian a la pantalla del **Dashboard SOC** hospedado en AWS.

   * *Resultado:* Muestran cómo el modelo de Machine Learning (ejecutado en Rust) correlacionó los 3 eventos, subió el riesgo del empleado de `0.12` a `0.88 (CRÍTICO)` por desviarse del comportamiento normal de Contabilidad y disparó el aislamiento preventivo.