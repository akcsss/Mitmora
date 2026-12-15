//! Embeds the application icon into the Windows executable.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=mitmora.rc");
    println!("cargo:rerun-if-changed=assets/mitmora.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("mitmora.rc", embed_resource::NONE).manifest_required()?;
    }
    Ok(())
}
