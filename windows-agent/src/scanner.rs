use apolo_shared::SandboxFileInfo;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const SUSPICIOUS_EXTENSIONS: &[&str] = &["exe", "com", "bat", "cmd", "ps1", "vbs", "hta", "scr", "msi"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Executable,
    PdfDocument,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PdfScanResult {
    pub is_suspicious: bool,
    pub indicators: Vec<String>,
    pub sanitized_path: Option<PathBuf>,
    pub threat_score: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinaryCapabilities {
    pub uses_webcam: bool,
    pub uses_microphone: bool,
    pub uses_shell: bool,
    pub has_eicar: bool,
    pub matched_indicators: Vec<String>,
}

pub fn is_suspicious_executable(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| SUSPICIOUS_EXTENSIONS.iter().any(|s| ext.eq_ignore_ascii_case(s)))
        .unwrap_or(false)
}

pub fn classify_target(path: &Path) -> Option<TargetKind> {
    let name = path.file_name().and_then(|n| n.to_str())?.to_ascii_lowercase();
    if name.ends_with("_sanitized.pdf")
        || name.ends_with(".crdownload")
        || name.ends_with(".part")
        || name.ends_with(".tmp")
        || name == "run_sandbox.wsb"
        || name == "apolo-windows-agent.exe"
        || name == "aegis-windows-agent.exe"
        || name == "report.json"
    {
        return None;
    }

    if is_suspicious_executable(path) {
        Some(TargetKind::Executable)
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false)
    {
        Some(TargetKind::PdfDocument)
    } else {
        None
    }
}

pub fn compute_file_info(path: &Path) -> Result<SandboxFileInfo, std::io::Error> {
    let bytes = fs::read(path)?;
    let size_bytes = bytes.len() as u64;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = format!("{:x}", hasher.finalize());

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown_binary.exe")
        .to_string();

    Ok(SandboxFileInfo {
        filename,
        sha256,
        size_bytes,
    })
}

fn is_pdf_delim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<' | b'[' | b'/')
}

fn replace_all_exact(buf: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    assert_eq!(needle.len(), replacement.len());
    if needle.is_empty() || buf.len() < needle.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= buf.len() {
        if &buf[i..i + needle.len()] == needle {
            buf[i..i + needle.len()].copy_from_slice(replacement);
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn replace_short_token_with_delim(buf: &mut [u8], token: &[u8], replacement: &[u8]) -> usize {
    assert_eq!(token.len(), replacement.len());
    if buf.len() <= token.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + token.len() < buf.len() {
        if &buf[i..i + token.len()] == token && is_pdf_delim(buf[i + token.len()]) {
            buf[i..i + token.len()].copy_from_slice(replacement);
            count += 1;
            i += token.len() + 1;
        } else {
            i += 1;
        }
    }
    count
}

fn build_sanitized_pdf_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document");
    parent.join(format!("{}_sanitized.pdf", stem))
}

pub fn inspect_and_sanitize_pdf(path: &Path) -> Result<PdfScanResult, std::io::Error> {
    let mut bytes = fs::read(path)?;
    let mut indicators = Vec::new();

    if replace_all_exact(&mut bytes, b"/JavaScript", b"/ApoloDisJS") > 0 {
        indicators.push("/JavaScript (codigo JS embebido)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/OpenAction", b"/ApoloDisOA") > 0 {
        indicators.push("/OpenAction (ejecucion automatica al abrir)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/Launch", b"/NoLnch") > 0 {
        indicators.push("/Launch (lanzador de comando externo)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/EmbeddedFile", b"/ApoloDisFile") > 0 {
        indicators.push("/EmbeddedFile (archivo adjunto oculto)".to_string());
    }
    if replace_all_exact(&mut bytes, b"/RichMedia", b"/ApoloDisR") > 0 {
        indicators.push("/RichMedia (contenido multimedia activo)".to_string());
    }
    if replace_short_token_with_delim(&mut bytes, b"/JS", b"/No") > 0 {
        indicators.push("/JS (payload JavaScript en diccionario)".to_string());
    }
    if replace_short_token_with_delim(&mut bytes, b"/AA", b"/No") > 0 {
        indicators.push("/AA (accion adicional automatica)".to_string());
    }
    if bytes
        .windows(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE".len())
        .any(|w| w == b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    {
        indicators.push("EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_string());
    }

    if indicators.is_empty() {
        return Ok(PdfScanResult {
            is_suspicious: false,
            indicators,
            sanitized_path: None,
            threat_score: 0.0,
        });
    }

    // CDR preservando exactamente la longitud de bytes para mantener valida la tabla xref.
    let sanitized_path = build_sanitized_pdf_path(path);
    fs::write(&sanitized_path, &bytes)?;

    Ok(PdfScanResult {
        is_suspicious: true,
        indicators,
        sanitized_path: Some(sanitized_path),
        threat_score: 0.88,
    })
}

pub fn scan_binary_capabilities(path: &Path) -> BinaryCapabilities {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return BinaryCapabilities::default(),
    };

    // Compacta bytes nulos intercalados (UTF-16LE) manteniendo ASCII legible en minusculas.
    let ascii: String = bytes
        .iter()
        .filter(|&&b| b != 0)
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                (b as char).to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();

    let mut caps = BinaryCapabilities::default();

    let webcam_sigs = [
        ("avicap32", "API DirectShow/VFW avicap32"),
        ("capcreatecapturewindow", "Captura de camara capCreateCaptureWindow"),
        ("mfcreatedevicesource", "MediaFoundation MFCreateDeviceSource"),
        ("imfmediasource", "MediaFoundation IMFMediaSource"),
        ("videocapture", "VideoCapture webcam"),
        ("directshow video", "DirectShow Video"),
        (r"consentstore\webcam", "Privacy ConsentStore Webcam"),
    ];
    for (sig, label) in webcam_sigs {
        if ascii.contains(sig) {
            caps.uses_webcam = true;
            caps.matched_indicators.push(label.to_string());
        }
    }
    if ascii.contains("dshow") && ascii.contains("video=") {
        caps.uses_webcam = true;
        caps.matched_indicators.push("DirectShow video= device capture".to_string());
    }

    let mic_sigs = [
        ("waveinopen", "API de audio waveInOpen"),
        ("waveinstart", "Captura de audio waveInStart"),
        ("immdeviceenumerator", "WASAPI IMMDeviceEnumerator"),
        ("iaudiocaptureclient", "WASAPI IAudioCaptureClient"),
        ("wasapi", "WASAPI Audio Capture"),
        ("directshow audio", "DirectShow Audio"),
        (r"consentstore\microphone", "Privacy ConsentStore Microphone"),
    ];
    for (sig, label) in mic_sigs {
        if ascii.contains(sig) {
            caps.uses_microphone = true;
            caps.matched_indicators.push(label.to_string());
        }
    }
    if ascii.contains("dshow") && ascii.contains("audio=") {
        caps.uses_microphone = true;
        caps.matched_indicators.push("DirectShow audio= microphone capture".to_string());
    }

    let shell_sigs = [
        ("powershell", "Invocacion de PowerShell"),
        ("-enc ", "Flag PowerShell -enc"),
        ("-encodedcommand", "Flag PowerShell -EncodedCommand"),
        ("cmd.exe", "Invocacion de cmd.exe"),
        (r"currentversion\run", "Persistencia en registro Run"),
        ("urldownloadtofile", "Descarga URLDownloadToFile"),
        ("createremotethread", "Inyeccion CreateRemoteThread"),
    ];
    for (sig, label) in shell_sigs {
        if ascii.contains(sig) {
            caps.uses_shell = true;
            caps.matched_indicators.push(label.to_string());
        }
    }

    if ascii.contains("eicar-standard-antivirus-test-file") {
        caps.has_eicar = true;
        caps.matched_indicators.push("Firma EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_string());
    }

    caps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_suspicious_extensions() {
        assert!(is_suspicious_executable(Path::new("factura_noviembre.exe")));
        assert!(is_suspicious_executable(Path::new("eicar.com")));
        assert!(is_suspicious_executable(Path::new("DEPLOY.PS1")));
        assert!(is_suspicious_executable(Path::new("setup.msi")));
        assert!(is_suspicious_executable(Path::new("run.bat")));
        assert!(!is_suspicious_executable(Path::new("documento.pdf")));
        assert!(!is_suspicious_executable(Path::new("notas.txt")));
    }

    #[test]
    fn classifies_targets_and_skips_sanitized_outputs() {
        assert_eq!(
            classify_target(Path::new("factura.pdf")),
            Some(TargetKind::PdfDocument)
        );
        assert_eq!(
            classify_target(Path::new("archivo_sanitized.pdf")),
            None
        );
        assert_eq!(
            classify_target(Path::new("probe.exe")),
            Some(TargetKind::Executable)
        );
        assert_eq!(classify_target(Path::new("notas.txt")), None);
    }

    #[test]
    fn computes_real_sha256_and_size() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join("apolo_test_empty.exe");
        {
            let mut f = fs::File::create(&file_path).unwrap();
            f.write_all(b"").unwrap();
        }
        let info = compute_file_info(&file_path).unwrap();
        let _ = fs::remove_file(&file_path);

        assert_eq!(info.filename, "apolo_test_empty.exe");
        assert_eq!(info.size_bytes, 0);
        assert_eq!(
            info.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn inspects_and_sanitizes_clean_and_js_pdfs_preserving_length() {
        let temp_dir = std::env::temp_dir();
        let clean_pdf = temp_dir.join("apolo_test_clean.pdf");
        let js_pdf = temp_dir.join("apolo_test_js.pdf");
        let sanitized_expected = temp_dir.join("apolo_test_js_sanitized.pdf");

        let clean_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n%%EOF\n";
        let js_bytes = b"%PDF-1.3\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n%%EOF\n";

        fs::write(&clean_pdf, clean_bytes).unwrap();
        fs::write(&js_pdf, js_bytes).unwrap();

        let clean_res = inspect_and_sanitize_pdf(&clean_pdf).unwrap();
        assert!(!clean_res.is_suspicious);
        assert!(clean_res.sanitized_path.is_none());

        let js_res = inspect_and_sanitize_pdf(&js_pdf).unwrap();
        assert!(js_res.is_suspicious);
        assert!(js_res.indicators.iter().any(|i| i.contains("/OpenAction")));
        assert!(js_res.indicators.iter().any(|i| i.contains("/JavaScript")));
        let out_path = js_res.sanitized_path.unwrap();
        assert_eq!(out_path, sanitized_expected);

        let sanitized_bytes = fs::read(&out_path).unwrap();
        assert_eq!(sanitized_bytes.len(), js_bytes.len());
        let text = String::from_utf8_lossy(&sanitized_bytes);
        assert!(!text.contains("/OpenAction"));
        assert!(!text.contains("/JavaScript"));
        assert!(!text.contains("/JS ("));

        let _ = fs::remove_file(&clean_pdf);
        let _ = fs::remove_file(&js_pdf);
        let _ = fs::remove_file(&out_path);
    }

    #[test]
    fn detects_webcam_and_mic_capabilities_in_binary() {
        let temp_dir = std::env::temp_dir();
        let bin_path = temp_dir.join("apolo_test_cam_mic.exe");
        fs::write(&bin_path, b"MZ\0\0avicap32.dll\0capCreateCaptureWindowW\0winmm.dll\0waveInOpen\0").unwrap();

        let caps = scan_binary_capabilities(&bin_path);
        let _ = fs::remove_file(&bin_path);

        assert!(caps.uses_webcam);
        assert!(caps.uses_microphone);
    }
}
