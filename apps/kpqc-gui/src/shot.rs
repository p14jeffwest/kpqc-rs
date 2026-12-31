//! Development aid (feature `shot`): walks through the screens and saves a BMP
//! screenshot of each into `$KPQC_GUI_SHOT`, then closes the window. Used to check
//! the layout without clicking; not part of normal builds.

use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;

/// Screens to capture: name, and what to set up before the capture.
pub const SCREENS: &[&str] = &[
    "kem-both",
    "kem-sender",
    "kem-receiver",
    "hybrid",
    "hybrid-tamper",
    "hybrid-eph",
    "hybrid-ntru",
    "kem-ntru",
    "vectors-kat",
    "vectors-check",
    "vectors-all",
    "kem-from-kat",
    "docs",
    "log-hidden",
    "sig-empty",
    "sig-valid",
    "sig-not-valid",
    "sig-cannot-check",
    "sig-signer",
    "sig-verifier",
    "sig-from-kat",
    "sig-kat",
    "aimer-valid",
    "aimer-show-all",
    "aimer-kat",
    "aimer-from-kat",
    "aimer-running",
    "guide-kem",
    "guide-hybrid",
    "guide-sig",
    "guide-sig-done",
    "guide-vectors",
];

/// Progress through [`SCREENS`].
pub struct Shot {
    dir: PathBuf,
    screen: usize,
    frame: u32,
}

impl Shot {
    /// Active when `KPQC_GUI_SHOT` names a folder.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let dir = PathBuf::from(std::env::var_os("KPQC_GUI_SHOT")?);
        std::fs::create_dir_all(&dir).ok()?;
        Some(Self {
            dir,
            screen: 0,
            frame: 0,
        })
    }

    /// Called every frame. Returns the screen to set up when a new one starts.
    pub fn step(&mut self, ctx: &egui::Context) -> Option<&'static str> {
        ctx.request_repaint();
        self.frame += 1;
        let Some(&name) = SCREENS.get(self.screen) else {
            if self.frame > 10 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return None;
        };
        match self.frame {
            1 => return Some(name),
            8 => {
                let path = self.dir.join(format!("{name}.bmp"));
                ctx.request_screenshot(move |img| save_bmp(&path, &img));
            }
            14 => {
                self.screen += 1;
                self.frame = 0;
            }
            _ => {}
        }
        None
    }
}

fn save_bmp(path: &std::path::Path, img: &Arc<egui::ColorImage>) {
    let (w, h) = (img.width(), img.height());
    let row = (w * 3).div_ceil(4) * 4;
    let size = 54 + row * h;
    let mut b = Vec::with_capacity(size);
    let u32le = |v: usize| u32::try_from(v).unwrap_or(0).to_le_bytes();
    b.extend_from_slice(b"BM");
    b.extend_from_slice(&u32le(size));
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&u32le(54));
    b.extend_from_slice(&u32le(40));
    b.extend_from_slice(&u32le(w));
    b.extend_from_slice(&u32le(h));
    b.extend_from_slice(&[1, 0, 24, 0]);
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&u32le(row * h));
    b.extend_from_slice(&[0; 16]);
    for y in (0..h).rev() {
        let start = b.len();
        for p in &img.pixels()[y * w..(y + 1) * w] {
            b.extend_from_slice(&[p.b(), p.g(), p.r()]);
        }
        b.resize(start + row, 0);
    }
    let _ = std::fs::write(path, b);
}
