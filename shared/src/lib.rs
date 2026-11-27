use serde::{Deserialize, Serialize};

/// A. Evento de Extensión Web (`POST /telemetry/browser`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrowserTelemetryEvent {
    pub employee_id: String,
    pub device_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub details: BrowserEventDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BrowserEventDetails {
    pub original_url: String,
    pub punycode_url: String,
    pub detected_script: String,
    pub similarity_score: f64,
    pub action_taken: String,
}

/// B. Reporte de Detonación Windows Sandbox (`POST /sandbox/windows`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WindowsSandboxReport {
    pub employee_id: String,
    pub device_id: String,
    pub timestamp: String,
    pub file_info: SandboxFileInfo,
    pub sandbox_telemetry: SandboxTelemetry,
    pub verdict: String,
    pub threat_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxFileInfo {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxTelemetry {
    pub execution_time_ms: u64,
    pub spawned_processes: Vec<String>,
    pub modified_registry_keys: Vec<String>,
    pub network_attempts: Vec<String>,
    pub files_created: Vec<String>,
}

/// Resultado de evaluación del motor Wasm de detección homógrafa
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UrlAnalysisResult {
    pub is_suspicious: bool,
    pub event_type: String,
    pub original_url: String,
    pub punycode_url: String,
    pub domain: String,
    pub matched_target: Option<String>,
    pub detected_script: String,
    pub similarity_score: f64,
    pub action_taken: String,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_telemetry_matches_contract() {
        let evt = BrowserTelemetryEvent {
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            timestamp: "2026-11-27T14:32:00Z".into(),
            event_type: "HOMOGRAPH_BLOCKED".into(),
            details: BrowserEventDetails {
                original_url: "https://аpple-support.com/login".into(),
                punycode_url: "https://xn--pple-support-97a.com/login".into(),
                detected_script: "Cyrillic".into(),
                similarity_score: 0.94,
                action_taken: "BLOCKED".into(),
            },
        };
        let json = serde_json::to_value(&evt).unwrap();
        assert_eq!(json["employee_id"], "emp_042");
        assert_eq!(json["event_type"], "HOMOGRAPH_BLOCKED");
        assert_eq!(json["details"]["detected_script"], "Cyrillic");
    }

    #[test]
    fn windows_sandbox_matches_contract() {
        let rep = WindowsSandboxReport {
            employee_id: "emp_042".into(),
            device_id: "win_qro_01".into(),
            timestamp: "2026-11-27T14:35:10Z".into(),
            file_info: SandboxFileInfo {
                filename: "factura_noviembre.exe".into(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                size_bytes: 245760,
            },
            sandbox_telemetry: SandboxTelemetry {
                execution_time_ms: 15000,
                spawned_processes: vec!["cmd.exe".into(), "powershell.exe -enc ...".into()],
                modified_registry_keys: vec!["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".into()],
                network_attempts: vec!["185.220.101.4:443".into()],
                files_created: vec!["C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Temp\\payload.dll".into()],
            },
            verdict: "MALICIOUS".into(),
            threat_score: 0.91,
        };
        let json = serde_json::to_value(&rep).unwrap();
        assert_eq!(json["verdict"], "MALICIOUS");
        assert_eq!(json["file_info"]["filename"], "factura_noviembre.exe");
    }
}
