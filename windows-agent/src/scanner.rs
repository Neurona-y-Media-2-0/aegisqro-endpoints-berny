use aegis_shared::SandboxFileInfo;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const SUSPICIOUS_EXTENSIONS: &[&str] = &["exe", "bat", "ps1", "msi"];

pub fn is_suspicious_executable(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| SUSPICIOUS_EXTENSIONS.iter().any(|s| ext.eq_ignore_ascii_case(s)))
        .unwrap_or(false)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_suspicious_extensions() {
        assert!(is_suspicious_executable(Path::new("factura_noviembre.exe")));
        assert!(is_suspicious_executable(Path::new("DEPLOY.PS1")));
        assert!(is_suspicious_executable(Path::new("setup.msi")));
        assert!(is_suspicious_executable(Path::new("run.bat")));
        assert!(!is_suspicious_executable(Path::new("documento.pdf")));
        assert!(!is_suspicious_executable(Path::new("notas.txt")));
    }

    #[test]
    fn computes_real_sha256_and_size() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join("aegis_test_empty.exe");
        {
            let mut f = fs::File::create(&file_path).unwrap();
            f.write_all(b"").unwrap();
        }
        let info = compute_file_info(&file_path).unwrap();
        let _ = fs::remove_file(&file_path);

        assert_eq!(info.filename, "aegis_test_empty.exe");
        assert_eq!(info.size_bytes, 0);
        assert_eq!(
            info.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
