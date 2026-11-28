use apolo_shared::{SandboxFileInfo, SandboxTelemetry, WindowsSandboxReport};
use apolo_windows_agent::scanner::TargetKind;
use apolo_windows_agent::{monitor, scanner, watcher, wsb};
use chrono::Utc;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
struct AgentConfig {
    api_url: String,
    api_key: String,
    employee_id: String,
    device_id: String,
}

impl AgentConfig {
    fn from_env() -> Self {
        Self {
            api_url: env::var("APOLO_API_URL")
                .or_else(|_| env::var("AEGIS_API_URL"))
                .unwrap_or_else(|_| "http://54.146.211.248:8080/v1".to_string()),
            api_key: env::var("APOLO_API_KEY")
                .or_else(|_| env::var("AEGIS_API_KEY"))
                // Token de equipo esperado por AWS xotla-server
                .unwrap_or_else(|_| "aegis-qro-team-token-2026".to_string()),
            employee_id: env::var("APOLO_EMPLOYEE_ID")
                .or_else(|_| env::var("AEGIS_EMPLOYEE_ID"))
                .unwrap_or_else(|_| "emp_042".to_string()),
            device_id: env::var("APOLO_DEVICE_ID")
                .or_else(|_| env::var("AEGIS_DEVICE_ID"))
                .unwrap_or_else(|_| "win_qro_01".to_string()),
        }
    }
}

fn send_report_with_fallback(cfg: &AgentConfig, report: &WindowsSandboxReport) -> bool {
    let candidates = if env::var("APOLO_API_URL").is_ok() || env::var("AEGIS_API_URL").is_ok() {
        vec![cfg.api_url.clone()]
    } else {
        vec![cfg.api_url.clone(), "http://127.0.0.1:8080/v1".to_string()]
    };

    for endpoint in &candidates {
        match monitor::post_sandbox_report(endpoint, &cfg.api_key, report) {
            Ok(status) => {
                println!(
                    "[Apolo] Telemetria enviada con exito a {}/sandbox/windows (HTTP {})",
                    endpoint, status
                );
                return true;
            }
            Err(err) => println!(
                "[Apolo] Endpoint {}/sandbox/windows no disponible ({})",
                endpoint, err
            ),
        }
    }
    println!("[Apolo] Ningun endpoint disponible - Reporte listo en stdout.");
    false
}

fn handle_pdf_file(path: &Path, cfg: &AgentConfig) -> Option<WindowsSandboxReport> {
    let file_info = scanner::compute_file_info(path).ok()?;
    match scanner::inspect_and_sanitize_pdf(path) {
        Ok(res) if !res.is_suspicious => {
            println!(
                "[Apolo][PDF] Archivo limpio verificado: {} (sin scripts ni acciones ocultas)",
                file_info.filename
            );
            None
        }
        Ok(res) => {
            println!(
                "[Apolo][PDF] AMENAZA DETECTADA en {}: {:?}",
                file_info.filename, res.indicators
            );
            let mut files_created = Vec::new();
            if let Some(ref sanitized) = res.sanitized_path {
                println!(
                    "[Apolo][CDR] Copia neutralizada segura guardada en: {}",
                    sanitized.display()
                );
                files_created.push(sanitized.display().to_string());
            }

            let report = WindowsSandboxReport {
                employee_id: cfg.employee_id.clone(),
                device_id: cfg.device_id.clone(),
                timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                file_info,
                sandbox_telemetry: SandboxTelemetry {
                    execution_time_ms: 45,
                    spawned_processes: res.indicators,
                    modified_registry_keys: Vec::new(),
                    network_attempts: Vec::new(),
                    files_created,
                },
                verdict: "MALICIOUS".to_string(),
                threat_score: res.threat_score,
            };
            println!(
                "[Apolo] WindowsSandboxReport (PDF/CDR) generado:\n{}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            send_report_with_fallback(cfg, &report);
            Some(report)
        }
        Err(e) => {
            eprintln!("[Apolo][PDF] Error leyendo {}: {}", path.display(), e);
            None
        }
    }
}

fn run_real_windows_sandbox(path: &Path, file_info: &SandboxFileInfo) -> Option<SandboxTelemetry> {
    let job_id = Utc::now().timestamp_millis();
    let base_dir = env::temp_dir()
        .join("apolo_sandbox")
        .join(format!("job_{}", job_id));
    let in_dir = base_dir.join("in");
    let out_dir = base_dir.join("out");
    if fs::create_dir_all(&in_dir).is_err() || fs::create_dir_all(&out_dir).is_err() {
        return None;
    }

    let sample_dest = in_dir.join(&file_info.filename);
    if fs::copy(path, &sample_dest).is_err() {
        return None;
    }
    if let Ok(self_exe) = env::current_exe() {
        let _ = fs::copy(self_exe, in_dir.join("apolo-windows-agent.exe"));
    }

    let guest_agent = format!(r"{}\apolo-windows-agent.exe", wsb::GUEST_SHARE_DIR);
    let wsb_path = wsb::write_wsb_file_with_outbox(
        &base_dir,
        &in_dir,
        &out_dir,
        &file_info.filename,
        &guest_agent,
    )
    .ok()?;
    println!("[Apolo] Generado WSB aislado real: {}", wsb_path.display());

    let mut child = Command::new(r"C:\Windows\System32\WindowsSandbox.exe")
        .arg(&wsb_path)
        .spawn()
        .ok()?;

    let report_path = out_dir.join("report.json");
    let wait_start = Instant::now();
    let mut guest_telemetry: Option<SandboxTelemetry> = None;
    while wait_start.elapsed() < Duration::from_secs(20) {
        if report_path.exists() {
            if let Ok(raw) = fs::read_to_string(&report_path) {
                if let Ok(parsed) = serde_json::from_str::<SandboxTelemetry>(&raw) {
                    guest_telemetry = Some(parsed);
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(500));
    }

    let _ = child.kill();
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "WindowsSandboxClient.exe"])
        .output();

    guest_telemetry
}

fn handle_suspicious_file(
    path: &Path,
    cfg: &AgentConfig,
    force_guest_mode: bool,
    guest_out_report: Option<&Path>,
) -> WindowsSandboxReport {
    let file_info = scanner::compute_file_info(path).unwrap_or_else(|_| SandboxFileInfo {
        filename: path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("factura_noviembre.exe")
            .to_string(),
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        size_bytes: 245760,
    });

    if force_guest_mode {
        println!(
            "[Apolo Guest Monitor] Detonando {} dentro del entorno aislado...",
            file_info.filename
        );
        let telemetry = monitor::run_guest_detonation(path, guest_out_report);
        return monitor::build_malicious_report(
            &cfg.employee_id,
            &cfg.device_id,
            file_info,
            telemetry,
        );
    }

    let caps = scanner::scan_binary_capabilities(path);
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let abs_parent = fs::canonicalize(parent_dir).unwrap_or_else(|_| parent_dir.to_path_buf());

    let mut telemetry = if monitor::is_windows_sandbox_installed() {
        println!("[Apolo] WindowsSandbox.exe detectado. Lanzando detonacion aislada...");
        run_real_windows_sandbox(path, &file_info)
            .unwrap_or_else(|| monitor::inspect_processes_and_collect_telemetry(15000))
    } else {
        let guest_agent = format!(r"{}\apolo-windows-agent.exe", wsb::GUEST_SHARE_DIR);
        match wsb::write_wsb_file(&abs_parent, &abs_parent, &file_info.filename, &guest_agent) {
            Ok(wsb_path) => println!(
                "[Apolo] Generado archivo WSB dinamico: {}",
                wsb_path.display()
            ),
            Err(e) => eprintln!("[Apolo] Advertencia al escribir run_sandbox.wsb: {}", e),
        }
        println!(
            "[Apolo] WindowsSandbox.exe no instalado -> analisis estatico + simulacion segura de detonacion (sin ejecutar el binario en el host)..."
        );
        monitor::inspect_processes_and_collect_telemetry(15000)
    };

    let sensors = monitor::query_webcam_and_mic_access();
    monitor::enrich_telemetry_with_capabilities(&mut telemetry, &file_info.filename, &caps, &sensors);

    let report = monitor::build_malicious_report(&cfg.employee_id, &cfg.device_id, file_info, telemetry);
    let json_pretty = serde_json::to_string_pretty(&report).unwrap();
    println!("[Apolo] WindowsSandboxReport generado:\n{}", json_pretty);

    send_report_with_fallback(cfg, &report);
    report
}

fn dispatch_file_inspection(path: &Path, cfg: &AgentConfig) -> Option<WindowsSandboxReport> {
    match scanner::classify_target(path) {
        Some(TargetKind::PdfDocument) => handle_pdf_file(path, cfg),
        Some(TargetKind::Executable) | None => Some(handle_suspicious_file(path, cfg, false, None)),
    }
}

fn run_demo(cfg: &AgentConfig) {
    println!("=== Apolo Windows Sandbox Agent - DEMO EN VIVO ===");
    let demo_dir = env::temp_dir().join("apolo_demo_downloads");
    let _ = fs::create_dir_all(&demo_dir);
    let sample_path = demo_dir.join("factura_noviembre.exe");

    let dummy_payload = vec![0x4Du8; 245760];
    fs::write(&sample_path, &dummy_payload).expect("No se pudo crear muestra de demo");

    println!(
        "[Apolo] Archivo sospechoso detectado en Downloads: {}",
        sample_path.display()
    );
    handle_suspicious_file(&sample_path, cfg, false, None);
}

fn run_test_all(cfg: &AgentConfig) {
    println!("=== Apolo Suite Multi-Herramienta (--test-all) ===");
    let dir = env::temp_dir().join("apolo_self_test");
    let _ = fs::create_dir_all(&dir);

    let clean_pdf = dir.join("documento_limpio.pdf");
    let js_pdf = dir.join("factura_trampa_js.pdf");
    let cam_mic_exe = dir.join("probe_cam_mic.exe");

    fs::write(
        &clean_pdf,
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n%%EOF\n",
    )
    .unwrap();
    fs::write(
        &js_pdf,
        b"%PDF-1.3\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert('Apolo Test')) >>\nendobj\n%%EOF\n",
    )
    .unwrap();
    fs::write(
        &cam_mic_exe,
        b"MZ\0\0avicap32.dll\0capCreateCaptureWindowW\0winmm.dll\0waveInOpen\0IMMDeviceEnumerator\0",
    )
    .unwrap();

    println!("\n[1/3] Probando PDF limpio...");
    let r1 = dispatch_file_inspection(&clean_pdf, cfg);
    assert!(r1.is_none(), "El PDF limpio no debe generar alerta");

    println!("\n[2/3] Probando PDF con /OpenAction + /JavaScript...");
    let r2 = dispatch_file_inspection(&js_pdf, cfg).expect("Debio detectar PDF con JS");
    assert_eq!(r2.verdict, "MALICIOUS");

    println!("\n[3/3] Probando binario .exe con acceso a Camara + Microfono...");
    let r3 = dispatch_file_inspection(&cam_mic_exe, cfg).expect("Debio analizar ejecutable");
    assert!(r3
        .sandbox_telemetry
        .spawned_processes
        .iter()
        .any(|p| p.contains("CAMARA WEB")));
    assert!(r3
        .sandbox_telemetry
        .spawned_processes
        .iter()
        .any(|p| p.contains("MICROFONO")));

    println!("\n[Apolo] --test-all COMPLETADO: 3/3 herramientas verificadas.");
}

fn enable_windows_sandbox_feature() {
    println!("[Apolo] Solicitando permisos de Administrador para habilitar Windows Sandbox...");
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-Command','Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All'",
        ])
        .status();
    match status {
        Ok(s) if s.success() => println!(
            "[Apolo] Asistente UAC lanzado. Cuando termine, reinicia Windows para activar WindowsSandbox.exe."
        ),
        Ok(s) => eprintln!("[Apolo] No se completo el lanzamiento UAC ({}).", s),
        Err(e) => eprintln!("[Apolo] Error lanzando PowerShell: {}", e),
    }
}

fn start_sensor_guardian_thread(cfg: AgentConfig) {
    thread::spawn(move || {
        let mut reported: HashSet<String> = HashSet::new();
        loop {
            for entry in monitor::query_webcam_and_mic_access() {
                if !entry.is_active_now || monitor::is_trusted_media_app(&entry.exe_path) {
                    continue;
                }
                let key = format!("{}:{}", entry.sensor, entry.exe_path);
                if reported.contains(&key) {
                    continue;
                }
                reported.insert(key);

                let filename = Path::new(&entry.exe_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown.exe")
                    .to_string();
                let file_info = scanner::compute_file_info(Path::new(&entry.exe_path)).unwrap_or(
                    SandboxFileInfo {
                        filename: filename.clone(),
                        sha256: "live-sensor-access".to_string(),
                        size_bytes: 0,
                    },
                );
                let sensor_upper = entry.sensor.to_ascii_uppercase();
                println!(
                    "[Apolo][PRIVACY GUARDIAN] App no confiable abrio {}: {}",
                    sensor_upper, entry.exe_path
                );

                let report = WindowsSandboxReport {
                    employee_id: cfg.employee_id.clone(),
                    device_id: cfg.device_id.clone(),
                    timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                    file_info,
                    sandbox_telemetry: SandboxTelemetry {
                        execution_time_ms: 0,
                        spawned_processes: vec![
                            format!("[PRIVACY-LIVE] {} activo por {}", sensor_upper, entry.exe_path),
                        ],
                        modified_registry_keys: vec![format!(
                            r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
                            entry.sensor
                        )],
                        network_attempts: Vec::new(),
                        files_created: Vec::new(),
                    },
                    verdict: "MALICIOUS".to_string(),
                    threat_score: 0.89,
                };
                send_report_with_fallback(&cfg, &report);
            }
            thread::sleep(Duration::from_secs(4));
        }
    });
}

fn default_downloads_dir() -> PathBuf {
    env::var("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Downloads"))
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn start_full_protection(dir: &Path, cfg: &AgentConfig) {
    let sandbox_state = if monitor::is_windows_sandbox_installed() {
        "ACTIVO (WindowsSandbox.exe real)"
    } else {
        "MODO SEGURO (.wsb + analisis estatico; ejecuta --enable-sandbox para activar VM)"
    };
    println!("=== Apolo Windows Endpoint Protection (Suite Completa) ===");
    println!("  [1] Sandbox Windows : {}", sandbox_state);
    println!("  [2] Analizador/CDR  : ACTIVO (.pdf con /JavaScript, /OpenAction, /Launch)");
    println!("  [3] Sensor Guardian : ACTIVO (Webcam y Microfono en tiempo real via ConsentStore)");
    println!("  [4] Vigilancia Disk : ACTIVA en {}", dir.display());

    let online = monitor::send_device_handshake(
        &cfg.api_url,
        &cfg.api_key,
        &cfg.employee_id,
        &cfg.device_id,
    );
    println!(
        "  [5] Conexion SOC    : {} ({})",
        if online { "EN LINEA" } else { "OFFLINE/FALLBACK" },
        cfg.api_url
    );

    start_sensor_guardian_thread(cfg.clone());

    watcher::watch_directory_blocking(dir, |path| {
        println!("\n[Apolo] Nuevo archivo detectado: {}", path.display());
        dispatch_file_inspection(path, cfg);
    })
    .expect("Error iniciando watcher notify");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = AgentConfig::from_env();

    if args.len() >= 2 {
        match args[1].as_str() {
            "--demo" => {
                run_demo(&cfg);
                return;
            }
            "--test-all" => {
                run_test_all(&cfg);
                return;
            }
            "--enable-sandbox" => {
                enable_windows_sandbox_feature();
                return;
            }
            "--scan-file" => {
                let target = args
                    .get(2)
                    .expect("Uso: apolo-windows-agent --scan-file <path>");
                dispatch_file_inspection(Path::new(target), &cfg);
                return;
            }
            "--guest-monitor" => {
                let target = args
                    .get(2)
                    .map(|s| s.as_str())
                    .unwrap_or("factura_noviembre.exe");
                let out_json = args.get(3).map(Path::new);
                handle_suspicious_file(Path::new(target), &cfg, true, out_json);
                return;
            }
            "--watch" => {
                let dir = args
                    .get(2)
                    .map(PathBuf::from)
                    .unwrap_or_else(default_downloads_dir);
                start_full_protection(&dir, &cfg);
                return;
            }
            _ => {}
        }
    }

    let dir = default_downloads_dir();
    start_full_protection(&dir, &cfg);
}
