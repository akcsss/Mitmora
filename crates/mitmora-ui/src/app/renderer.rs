//! Windows rendering policy. Only retry before the UI and tray have been created.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui_wgpu::{SurfaceErrorAction, WgpuSetup};
use eframe::{EframePumpStatus, NativeOptions, Renderer, UserEvent};
use winit::event_loop::{ControlFlow, EventLoop};

use super::{Error, MitmoraApp};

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
    create: impl FnOnce(&eframe::CreationContext<'_>) -> MitmoraApp,
) -> Result<(), Error> {
    configure_dx12(&mut options);
    let mut event_loop = EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(|err| Error::Eframe(err.to_string()))?;
    let mut pending = Some(create);
    loop {
        let mut quitting = None;
        let app = eframe::create_native(
            title,
            options.clone(),
            Box::new(|cc| {
                let create = pending.take().ok_or("UI already created")?;
                let app = create(cc);
                quitting = Some(Arc::clone(&app.quitting));
                Ok(Box::new(app))
            }),
            &event_loop,
        );
        run_event_loop(app, &mut event_loop)?;
        if let Some(quitting) = quitting {
            return check_shutdown(quitting.load(Ordering::Relaxed));
        }
        if options.renderer == Renderer::Glow {
            return Err(Error::Eframe("No renderer initialized".into()));
        }
        tracing::warn!(target: "mitmora_render", "DX12 startup failed, trying OpenGL");
        options.renderer = Renderer::Glow;
    }
}

// eframe also calls event_loop.exit() on internal errors. Its external pump
// exposes only the exit code, which is zero in both cases.
fn check_shutdown(accepted: bool) -> Result<(), Error> {
    if accepted {
        Ok(())
    } else {
        Err(Error::UnexpectedExit)
    }
}

fn run_event_loop(
    mut app: eframe::EframeWinitApplication<'_>,
    event_loop: &mut EventLoop<UserEvent>,
) -> Result<(), Error> {
    loop {
        match app.pump_eframe_app(event_loop, None) {
            // eframe 0.33 leaves Poll set after requesting a redraw (egui#8326).
            // Hidden Win32 windows may never receive WM_PAINT to clear it.
            // Wait for messages, preserving any scheduled WaitUntil deadline.
            EframePumpStatus::Continue(ControlFlow::Poll) => {
                event_loop.set_control_flow(ControlFlow::Wait)
            }
            EframePumpStatus::Continue(_) => {}
            EframePumpStatus::Exit(0) => return Ok(()),
            EframePumpStatus::Exit(code) => {
                return Err(Error::Eframe(format!("event loop exited with code {code}")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_exit_code_requires_an_accepted_close_request() {
        assert!(matches!(check_shutdown(false), Err(Error::UnexpectedExit)));
        assert!(check_shutdown(true).is_ok());
    }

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
