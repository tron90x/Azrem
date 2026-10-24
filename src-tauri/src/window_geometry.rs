/// Logical client dimensions; leave space for native decorations and panels.
/// Minimum sizes must shrink too on small/high-DPI displays.
fn dimensions(width: f64, height: f64, scale: f64) -> (f64, f64, f64, f64) {
    let width = (width / scale - 48.0).max(1.0);
    let height = (height / scale - 80.0).max(1.0);
    (
        width.min(1100.0),
        height.min(640.0),
        width.min(720.0),
        height.min(480.0),
    )
}

/// WebKit can initialize GStreamer before per-view settings take effect.
/// Keep only WebKit's basic app/core elements, never scan hardware codecs or
/// change the user's registry. WebKit still requires appsink with media disabled.
/// Called on the startup thread, before GTK/WebKit or worker threads exist.
#[cfg(target_os = "linux")]
pub(super) fn media_environment() -> std::io::Result<tempfile::TempDir> {
    let registry = tempfile::tempdir()?;
    let plugins = registry.path().join("plugins");
    std::fs::create_dir(&plugins)?;
    let mut roots = Vec::new();
    if let Some(appdir) = std::env::var_os("APPDIR") {
        roots.push(std::path::PathBuf::from(appdir).join("usr/lib/azrem-media"));
    }
    roots.extend([
        std::path::PathBuf::from(format!(
            "/usr/lib/{}-linux-gnu/gstreamer-1.0",
            std::env::consts::ARCH
        )),
        "/usr/lib64/gstreamer-1.0".into(),
        "/usr/lib/gstreamer-1.0".into(),
    ]);
    for name in ["libgstapp.so", "libgstcoreelements.so"] {
        let source = roots
            .iter()
            .map(|root| root.join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("required GStreamer base plugin {name}"),
                )
            })?;
        std::os::unix::fs::symlink(source, plugins.join(name))?;
    }
    for key in [
        "GST_PLUGIN_PATH",
        "GST_PLUGIN_SYSTEM_PATH",
        "GST_PLUGIN_PATH_1_0",
        "GST_PLUGIN_SYSTEM_PATH_1_0",
    ] {
        std::env::set_var(key, &plugins);
    }
    std::env::set_var("GST_REGISTRY_1_0", registry.path().join("registry.bin"));
    // Only the two known CPU-only plugins are visible; no out-of-process
    // scanner or distribution-specific scanner executable is needed.
    std::env::set_var("GST_REGISTRY_FORK", "no");
    Ok(registry)
}

pub(super) fn open(app: &tauri::App) -> tauri::Result<()> {
    let config = &app.config().app.windows[0];
    let mut builder = tauri::WebviewWindowBuilder::from_config(app, config)?;
    if let Some(monitor) = app.primary_monitor()? {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let (width, height, min_width, min_height) = dimensions(
            f64::from(area.size.width),
            f64::from(area.size.height),
            scale,
        );
        builder = builder
            .inner_size(width, height)
            .min_inner_size(min_width, min_height);
    }
    let window = builder.build()?;
    // Center the realized outer frame, not just the HTML client area: GTK's
    // title bar and shadows otherwise shift the client below the work area.
    window.center()?;
    #[cfg(target_os = "linux")]
    window.with_webview(|platform| {
        use webkit2gtk::{HardwareAccelerationPolicy, SettingsExt, WebViewExt};
        if let Some(settings) = platform.inner().settings() {
            // This is a local text/crypto UI, not a media player or a 3D canvas.
            // VA-API discovery has reproduced i965 scanner crashes and a stuck close.
            settings.set_enable_media(false);
            settings.set_enable_mediasource(false);
            settings.set_enable_media_stream(false);
            settings.set_enable_webaudio(false);
            settings.set_enable_webgl(false);
            settings.set_hardware_acceleration_policy(HardwareAccelerationPolicy::Never);
        }
    })?;
    #[cfg(not(target_os = "linux"))]
    let _ = window;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_and_minimum_fit_small_and_scaled_work_areas() {
        assert_eq!(
            dimensions(1366.0, 728.0, 1.0),
            (1100.0, 640.0, 720.0, 480.0)
        );
        for (width, height, scale) in [
            (1366.0, 728.0, 2.0),
            (800.0, 560.0, 1.0),
            (3840.0, 2080.0, 2.0),
        ] {
            let (w, h, min_w, min_h) = dimensions(width, height, scale);
            assert!(w + 48.0 <= width / scale && h + 80.0 <= height / scale);
            assert!(min_w <= w && min_h <= h);
        }
    }
}
