use std::io::{self, Write as _};
use std::path::Path;

use sha2::{Digest as _, Sha256};

fn main() -> io::Result<()> {
    const WHEEL: &str = "assets/mitmproxy_windows-0.12.16-py3-none-any.whl";
    const SHA256: &str = "76212883db106952baebd2327f6c6ab08c2a70ab988cc3ddc7b170d54941a799";
    let mut cargo = io::stdout().lock();
    writeln!(cargo, "cargo:rerun-if-changed={WHEEL}")?;
    writeln!(cargo, "cargo:rustc-check-cfg=cfg(embedded_redirector)")?;
    let target = std::env::var("TARGET").unwrap_or_default();
    if target == "x86_64-pc-windows-msvc" && Path::new(WHEEL).is_file() {
        let hash: String = Sha256::digest(std::fs::read(WHEEL)?)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if hash != SHA256 {
            return Err(io::Error::other(
                "embedded redirector wheel checksum mismatch",
            ));
        }
        writeln!(cargo, "cargo:rustc-cfg=embedded_redirector")?;
    }
    Ok(())
}
