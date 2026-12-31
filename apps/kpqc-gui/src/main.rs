//! `kpqc-gui`: PQC Calculator, the desktop GUI of the KpqC calculator (egui/eframe).
//!
//! For testing and learning. Not independently audited, and not a KCMVP-validated
//! implementation. Calls `calc-core` directly (ADR-0011 decision 1). Design:
//! `docs/calc/1-plan.md` section 8.

#![forbid(unsafe_code)]
// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod guide;
// One help text per line: the test in help.rs reads the source lines.
#[rustfmt::skip]
mod help;
mod hybrid_view;
mod log;
mod session;
#[cfg(feature = "shot")]
mod shot;
mod theme;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> eframe::Result {
    let size = [1200.0, 860.0];
    // Screenshots at another window size, e.g. KPQC_GUI_SIZE=1280x650.
    #[cfg(feature = "shot")]
    let size = std::env::var("KPQC_GUI_SIZE")
        .ok()
        .and_then(|v| {
            v.split_once('x')
                .and_then(|(w, h)| Some([w.parse().ok()?, h.parse().ok()?]))
        })
        .unwrap_or(size);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("PQC Calculator (for testing and learning)")
            .with_inner_size(size),
        ..Default::default()
    };
    eframe::run_native(
        "PQC Calculator",
        options,
        Box::new(|cc| Ok(Box::new(app::CalcApp::new(&cc.egui_ctx)))),
    )
}

// A web build is possible later (eframe `WebRunner`); it is not shipped yet.
#[cfg(target_arch = "wasm32")]
fn main() {}
