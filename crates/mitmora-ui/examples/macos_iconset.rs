//! Render the application's procedural icon in the sizes expected by macOS iconutil.

use std::error::Error;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let directory = PathBuf::from(std::env::args_os().nth(1).ok_or("missing iconset path")?);
    fs::create_dir_all(&directory)?;
    for points in [16, 32, 128, 256, 512] {
        for (scale, suffix) in [(1, ""), (2, "@2x")] {
            let size = points * scale;
            let path = directory.join(format!("icon_{points}x{points}{suffix}.png"));
            let mut encoder = png::Encoder::new(BufWriter::new(File::create(path)?), size, size);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header()?;
            writer.write_image_data(&mitmora_ui::app_icon_sized(size).rgba)?;
            writer.finish()?;
        }
    }
    Ok(())
}
