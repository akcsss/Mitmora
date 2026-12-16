//! Windows rendering policy. Only retry before the UI and tray have been created.

use std::sync::Arc;

use eframe::egui_wgpu::{SurfaceErrorAction, WgpuSetup};
use eframe::{AppCreator, NativeOptions, Renderer};

fn configure_dx12(options: &mut NativeOptions) {
    options.renderer = Renderer::Wgpu;
    let config = &mut options.wgpu_options;
    if let WgpuSetup::CreateNew(setup) = &mut config.wgpu_setup {
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        let descriptor = Arc::clone(&setup.device_descriptor);
        setup.device_descriptor = Arc::new(move |adapter| wgpu::DeviceDescriptor {
            // A mostly idle desktop UI doesn't need the default large DX12 allocation blocks.
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            ..descriptor(adapter)
        });
    }
    config.on_surface_error = Arc::new(|error| {
        if error != wgpu::SurfaceError::Outdated {
            tracing::warn!(target: "mitmora_render", %error, "DX12 surface error");
        }
        match error {
            wgpu::SurfaceError::Lost | wgpu::SurfaceError::Outdated => {
                SurfaceErrorAction::RecreateSurface
            }
            _ => SurfaceErrorAction::SkipFrame,
        }
    });
}

pub(super) fn run_native(
    title: &str,
    mut options: NativeOptions,
    create: AppCreator<'_>,
) -> eframe::Result {
    configure_dx12(&mut options);
    let mut pending = Some(create);
    let result = eframe::run_native(
        title,
        options.clone(),
        Box::new(|cc| {
            let create = pending.take().ok_or("UI already created")?;
            create(cc)
        }),
    );
    if let (Err(eframe::Error::Wgpu(error)), Some(create)) = (&result, pending) {
        tracing::warn!(target: "mitmora_render", %error, "DX12 startup failed, trying OpenGL");
        options.renderer = Renderer::Glow;
        return eframe::run_native(title, options, create);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx12_reconfigures_lost_surfaces_but_skips_timeouts() {
        let mut options = NativeOptions::default();
        configure_dx12(&mut options);
        assert_eq!(options.renderer, Renderer::Wgpu);
        let config = options.wgpu_options;
        let WgpuSetup::CreateNew(setup) = config.wgpu_setup else {
            panic!("expected a new DX12 device");
        };
        assert_eq!(setup.instance_descriptor.backends, wgpu::Backends::DX12);
        for error in [wgpu::SurfaceError::Lost, wgpu::SurfaceError::Outdated] {
            assert!(matches!(
                (config.on_surface_error)(error),
                SurfaceErrorAction::RecreateSurface
            ));
        }
        assert!(matches!(
            (config.on_surface_error)(wgpu::SurfaceError::Timeout),
            SurfaceErrorAction::SkipFrame
        ));
    }
}
