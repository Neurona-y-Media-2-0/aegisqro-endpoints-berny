use std::fs;
use std::path::{Path, PathBuf};

pub const GUEST_SHARE_DIR: &str = r"C:\Users\WDAGUtilityAccount\Desktop\Quarantine";

pub fn generate_wsb_xml(host_quarantine_dir: &Path, filename: &str, agent_guest_cmd: &str) -> String {
    let host_dir = host_quarantine_dir.display();
    format!(
        r#"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{host_dir}</HostFolder>
      <SandboxFolder>{GUEST_SHARE_DIR}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{agent_guest_cmd} --guest-monitor "{GUEST_SHARE_DIR}\{filename}"</Command>
  </LogonCommand>
</Configuration>"#
    )
}

pub fn write_wsb_file(
    output_dir: &Path,
    host_quarantine_dir: &Path,
    filename: &str,
    agent_guest_cmd: &str,
) -> Result<PathBuf, std::io::Error> {
    let xml = generate_wsb_xml(host_quarantine_dir, filename, agent_guest_cmd);
    let wsb_path = output_dir.join("run_sandbox.wsb");
    fs::write(&wsb_path, xml)?;
    Ok(wsb_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_wsb_configuration() {
        let host = Path::new(r"C:\Users\Berny\Downloads");
        let xml = generate_wsb_xml(
            host,
            "factura_noviembre.exe",
            r"C:\Users\WDAGUtilityAccount\Desktop\Quarantine\aegis-windows-agent.exe",
        );

        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains("<MappedFolders>"));
        assert!(xml.contains("<MappedFolder>"));
        assert!(xml.contains(r"<HostFolder>C:\Users\Berny\Downloads</HostFolder>"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains("</MappedFolder>"));
        assert!(xml.contains("</MappedFolders>"));
        assert!(xml.contains("<LogonCommand>"));
        assert!(xml.contains("--guest-monitor"));
        assert!(xml.contains("factura_noviembre.exe"));
    }
}
