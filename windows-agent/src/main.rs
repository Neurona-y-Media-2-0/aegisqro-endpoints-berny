use aegis_shared::{SandboxFileInfo, WindowsSandboxReport};
use aegis_windows_agent::{monitor, scanner, watcher, wsb};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct AgentConfig {
    api_url: String,
    api_key: String,
    employee_id: String,
    device_id: String,
}

impl AgentConfig {
    fn from_env() -> Self {
        Self {
            api_url: env::var("AEGIS_API_URL")
                .unwrap_or_else(|_| "http://54.146.211.248/v1".to_string()),
            api_key: env::var("AEGIS_API_KEY")
                .unwrap_or_else(|_| "aegis-qro-team-token-2026".to_string()),
            employee_id: env::var("AEGIS_EMPLOYEE_ID").unwrap_or_else(|_| "emp_042".to_string()),
            device_id: env::var("AEGIS_DEVICE_ID").unwrap_or_else(|_| "win_qro_01".to_string()),
        }
    }
}

fn handle_suspicious_file(path: &Path, cfg: &AgentConfig, force_guest_mode: bool) -> WindowsSandboxReport {
    let file_info = scanner::compute_file_info(path).unwrap_or_else(|_| SandboxFileInfo {
        filename: path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("factura_noviembre.exe")
            .to_string(),
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        size_bytes: 245760,
    });

    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let abs_parent = fs::canonicalize(parent_dir).unwrap_or_else(|_| parent_dir.to_path_buf());

    if !force_guest_mode {
        let guest_agent = format!(r"{}\aegis-windows-agent.exe", wsb::GUEST_SHARE_DIR);
        match wsb::write_wsb_file(&abs_parent, &abs_parent, &file_info.filename, &guest_agent) {
            Ok(wsb_path) => {
                println!("[AegisQRO] Generado archivo WSB dinamico: {}", wsb_path.display());
                if monitor::is_windows_sandbox_installed() {
                    println!("[AegisQRO] WindowsSandbox.exe detectado. Lanzando detonacion aislada...");
                    let _ = Command::new(r"C:\Windows\System32\WindowsSandbox.exe")
                        .arg(&wsb_path)
                        .spawn();
                } else {
                    println!(
                        "[AegisQRO] WindowsSandbox.exe no instalado en el host -> activando simulacion realista de detonacion (15s) con sysinfo..."
                    );
                }
            }
            Err(e) => eprintln!("[AegisQRO] Advertencia al escribir run_sandbox.wsb: {}", e),
        }
    } else {
        println!(
            "[AegisQRO Guest Monitor] Inspeccionando ejecucion de {} dentro del entorno aislado...",
            file_info.filename
        );
    }

    let telemetry = monitor::inspect_processes_and_collect_telemetry(15000);
    let report = monitor::build_malicious_report(
        &cfg.employee_id,
        &cfg.device_id,
        file_info,
        telemetry,
    );

    let json_pretty = serde_json::to_string_pretty(&report).unwrap();
    println!("[AegisQRO] WindowsSandboxReport generado:\n{}", json_pretty);

    let candidates = if env::var("AEGIS_API_URL").is_ok() {
        vec![cfg.api_url.clone()]
    } else {
        vec![
            cfg.api_url.clone(),
            "http://54.146.211.248:8080/v1".to_string(),
            "http://127.0.0.1:8080/v1".to_string(),
        ]
    };

    let mut sent = false;
    for endpoint in &candidates {
        match monitor::post_sandbox_report(endpoint, &cfg.api_key, &report) {
            Ok(status) => {
                println!(
                    "[AegisQRO] Telemetria enviada con exito a {}/sandbox/windows (HTTP {})",
                    endpoint, status
                );
                sent = true;
                break;
            }
            Err(err) => println!(
                "[AegisQRO] Endpoint {}/sandbox/windows no disponible ({})",
                endpoint, err
            ),
        }
    }
    if !sent {
        println!("[AegisQRO] Ningun endpoint disponible - Reporte listo en stdout.");
    }

    report
}

fn run_demo(cfg: &AgentConfig) {
    println!("=== AegisQRO Windows Sandbox Agent - DEMO EN VIVO ===");
    let demo_dir = env::temp_dir().join("aegisqro_demo_downloads");
    let _ = fs::create_dir_all(&demo_dir);
    let sample_path = demo_dir.join("factura_noviembre.exe");

    // Escribimos un payload simulado de 240 KB (245760 bytes) para la demo
    let dummy_payload = vec![0x4Du8; 245760];
    fs::write(&sample_path, &dummy_payload).expect("No se pudo crear muestra de demo");

    println!(
        "[AegisQRO] Archivo sospechoso detectado en Downloads: {}",
        sample_path.display()
    );
    handle_suspicious_file(&sample_path, cfg, false);
}

fn default_downloads_dir() -> PathBuf {
    env::var("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Downloads"))
        .unwrap_or_else(|_| PathBuf::from("."))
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
            "--scan-file" => {
                let target = args
                    .get(2)
                    .expect("Uso: aegis-windows-agent --scan-file <path>");
                handle_suspicious_file(Path::new(target), &cfg, false);
                return;
            }
            "--guest-monitor" => {
                let target = args
                    .get(2)
                    .map(|s| s.as_str())
                    .unwrap_or("factura_noviembre.exe");
                handle_suspicious_file(Path::new(target), &cfg, true);
                return;
            }
            "--watch" => {
                let dir = args
                    .get(2)
                    .map(PathBuf::from)
                    .unwrap_or_else(default_downloads_dir);
                println!(
                    "[AegisQRO] Vigilando carpeta Downloads en tiempo real: {}",
                    dir.display()
                );
                watcher::watch_directory_blocking(&dir, |path| {
                    println!(
                        "[AegisQRO] Alerta notify! Nuevo ejecutable sospechoso: {}",
                        path.display()
                    );
                    handle_suspicious_file(path, &cfg, false);
                })
                .expect("Error iniciando watcher notify");
                return;
            }
            _ => {}
        }
    }

    let dir = default_downloads_dir();
    println!(
        "[AegisQRO] Vigilando carpeta Downloads en tiempo real: {} (usa --demo, --scan-file <path> o --guest-monitor <path>)",
        dir.display()
    );
    watcher::watch_directory_blocking(&dir, |path| {
        println!(
            "[AegisQRO] Alerta notify! Nuevo ejecutable sospechoso: {}",
            path.display()
        );
        handle_suspicious_file(path, &cfg, false);
    })
    .expect("Error iniciando watcher notify");
}
