//! Startup diagnostics contain fixed stages and graphics settings, never app data.
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};

pub(super) struct Startup {
    stage: AtomicU8,
    diagnostics: bool,
}
impl Startup {
    pub fn new(diagnostics: bool) -> Self {
        Self {
            stage: AtomicU8::new(0),
            diagnostics,
        }
    }
    pub fn frontend_ready(&self) {
        if self.stage.swap(1, Ordering::AcqRel) != 1 && self.diagnostics {
            eprintln!("[azrem startup] frontend-ready");
        }
    }
    pub fn frontend_failed(&self) {
        self.stage.store(2, Ordering::Release);
        eprintln!("[azrem startup] frontend-module-failed: run azrem --diagnostics; check installed frontend assets");
    }
    pub fn watch(self: Arc<Self>) {
        if self.diagnostics {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(20));
                if self.stage.load(Ordering::Acquire) == 0 {
                    eprintln!("[azrem startup] frontend-not-ready-after-20s: check page-load events and WebKit process errors");
                }
            });
        }
    }
}

/// Called before GTK/WebKit and before any application worker is created.
pub(super) fn environment(software_rendering: bool, diagnostics: bool) {
    #[cfg(target_os = "linux")]
    if software_rendering {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }
    }
    if diagnostics {
        eprintln!(
            "[azrem startup] version={} os={} arch={} embedded-assets={}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            cfg!(feature = "custom-protocol")
        );
        #[cfg(target_os = "linux")]
        {
            let setting = |key: &str| match std::env::var(key).as_deref() {
                Ok("x11") => "x11",
                Ok("wayland") => "wayland",
                Ok("0") => "0",
                Ok("1") => "1",
                Err(_) => "unset",
                _ => "other",
            };
            eprintln!(
                "[azrem startup] session={} gdk-backend={} wayland-display-present={} x-display-present={} flatpak={} dmabuf-disabled={}",
                setting("XDG_SESSION_TYPE"),
                setting("GDK_BACKEND"),
                std::env::var_os("WAYLAND_DISPLAY").is_some(),
                std::env::var_os("DISPLAY").is_some(),
                std::env::var_os("FLATPAK_ID").is_some(),
                setting("WEBKIT_DISABLE_DMABUF_RENDERER")
            );
            // These parameterless WebKit runtime version queries need no GTK instance.
            let (major, minor, micro) = unsafe {
                (
                    webkit2gtk::ffi::webkit_get_major_version(),
                    webkit2gtk::ffi::webkit_get_minor_version(),
                    webkit2gtk::ffi::webkit_get_micro_version(),
                )
            };
            eprintln!("[azrem startup] webkit={major}.{minor}.{micro}");
        }
    }
}

#[tauri::command]
pub(super) fn frontend_ready(startup: tauri::State<'_, Arc<Startup>>) {
    startup.frontend_ready();
}
#[tauri::command]
pub(super) fn frontend_failed(startup: tauri::State<'_, Arc<Startup>>) {
    startup.frontend_failed();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frontend_stages_distinguish_module_failure_from_readiness() {
        let startup = Startup::new(false);
        assert_eq!(startup.stage.load(Ordering::Acquire), 0);
        startup.frontend_failed();
        assert_eq!(startup.stage.load(Ordering::Acquire), 2);
        startup.frontend_ready();
        assert_eq!(startup.stage.load(Ordering::Acquire), 1);
        startup.frontend_ready();
        assert_eq!(startup.stage.load(Ordering::Acquire), 1);
    }
}
