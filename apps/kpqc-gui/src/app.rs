//! Drawing code. All state and operations are in [`crate::session`]; layout follows
//! `docs/calc/GUI-guide.md` (setup, then actions, then a view of the values; log at
//! the bottom).

use crate::guide::{DEFAULT_FOLDER, Guide, Spot};
use crate::help;
use crate::hybrid_view;
use crate::log;
use crate::session::checks::CheckTask;
use crate::session::{
    Action, Check, KatData, KatRow, Role, Session, Which, algorithm_table, diagnose, first_diff,
    kat_algorithms, kat_file, menu_order, signature_table,
};
use crate::theme::{self, ACCENT, AMBER, RED, icon};
use calc_core::SINGLE_KEMS;
use calc_core::codec::Encoding;
use calc_core::hybrid::Kdf;
use calc_core::testvec::VectorReport;
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};
#[cfg(feature = "shot")]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

mod guide_view;
mod sig_view;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Kem,
    Hybrid,
    Signature,
    Vectors,
    Docs,
}

/// What the Vectors and KAT tab checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VkSource {
    Kat,
    Vectors,
}

impl VkSource {
    const fn shown(self) -> VkShown {
        match self {
            Self::Kat => VkShown::Kat,
            Self::Vectors => VkShown::Vectors,
        }
    }
}

/// Which results the Vectors and KAT tab shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VkShown {
    Kat,
    Vectors,
    All,
}

/// The application.
pub struct CalcApp {
    s: Session,
    tab: Tab,
    vectors_dir: String,
    kat_alg: String,
    kat_rsp: String,
    kat_all: bool,
    vk_source: VkSource,
    vk_shown: VkShown,
    kat_open: Option<usize>,
    log_open: bool,
    log_errors_only: bool,
    /// The context line of the Signature tab is open.
    sig_ctx_open: bool,
    /// The Guide window: test paths of each tab.
    guide: Guide,
    /// The tab shown when the Guide window last looked (it follows tab changes).
    guide_tab: Tab,
    #[cfg(feature = "shot")]
    shot: Option<crate::shot::Shot>,
}

impl CalcApp {
    /// The application, with fonts and style installed.
    pub fn new(ctx: &egui::Context) -> Self {
        theme::setup(ctx);
        Self {
            s: Session::default(),
            tab: Tab::Kem,
            vectors_dir: DEFAULT_FOLDER.into(),
            kat_alg: "smaug-t-3".into(),
            kat_rsp: "baseline/smaug-t/kat/PQCkemKAT_smaugt_mode3.rsp".into(),
            kat_all: false,
            vk_source: VkSource::Kat,
            vk_shown: VkShown::Kat,
            kat_open: None,
            log_open: true,
            log_errors_only: false,
            sig_ctx_open: false,
            guide: Guide::default(),
            guide_tab: Tab::Kem,
            #[cfg(feature = "shot")]
            shot: crate::shot::Shot::from_env(),
        }
    }
}

const NOTICE: &str = "For testing and learning. Not independently audited or KCMVP-validated.";
const SIDE_WIDTH: f32 = 280.0;
/// Height of a value box before it scrolls.
const VALUE_HEIGHT: f32 = 120.0;

#[cfg(not(target_arch = "wasm32"))]
fn pick_open() -> Option<PathBuf> {
    rfd::FileDialog::new().pick_file()
}

#[cfg(not(target_arch = "wasm32"))]
fn pick_save(name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_file_name(name).save_file()
}

#[cfg(not(target_arch = "wasm32"))]
fn pick_folder() -> Option<PathBuf> {
    rfd::FileDialog::new().pick_folder()
}

#[cfg(target_arch = "wasm32")]
fn pick_open() -> Option<PathBuf> {
    None
}

#[cfg(target_arch = "wasm32")]
fn pick_save(_: &str) -> Option<PathBuf> {
    None
}

#[cfg(target_arch = "wasm32")]
fn pick_folder() -> Option<PathBuf> {
    None
}

fn check_badge(ui: &mut egui::Ui, c: &Check) {
    match c {
        Check::Empty => {}
        Check::Ok(m) => theme::badge(ui, true, m),
        Check::Bad(m) => theme::badge(ui, false, m),
    }
}

fn field_icon(w: Which) -> &'static str {
    match w {
        Which::Pk => icon::KEY,
        Which::Sk => icon::LOCK_KEY,
        Which::Ct => icon::ENVELOPE_SIMPLE,
        Which::SsEnc | Which::SsDec | Which::SsExpected => icon::HANDSHAKE,
    }
}

fn action_icon(a: Action) -> &'static str {
    match a {
        Action::Keygen => icon::KEY,
        Action::Encap => icon::LOCK_SIMPLE,
        Action::Decap => icon::LOCK_SIMPLE_OPEN,
        Action::FlipCt | Action::FlipEph => icon::FLASK,
    }
}

/// Which file buttons a field offers, and which were clicked.
#[derive(Default)]
struct FieldClicks {
    load: bool,
    save: bool,
    copy: bool,
}

/// Load / Save / Copy icon buttons, laid out right to left.
fn field_buttons(ui: &mut egui::Ui, can_load: bool, masked: bool, copy_text: &str) -> FieldClicks {
    let mut c = FieldClicks::default();
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let copy = ui
            .add_enabled_ui(!masked, |ui| theme::icon_button(ui, icon::COPY, "Copy"))
            .inner;
        if copy.clicked() {
            ui.ctx().copy_text(copy_text.to_string());
            c.copy = true;
        }
        c.save = theme::icon_button(
            ui,
            icon::FLOPPY_DISK,
            "Save… (*.pem: PEM-like text; other names: binary)",
        )
        .clicked();
        if can_load {
            c.load = theme::icon_button(
                ui,
                icon::FOLDER_OPEN,
                "Load… (binary or PEM-like, as the CLI's @FILE)",
            )
            .clicked();
        }
    });
    c
}

/// A one-line hex input with its check; a problem is written under it. With `reset`,
/// a button that brings back the default; returns whether it was clicked.
fn hex_input(ui: &mut egui::Ui, text: &mut String, hint: &str, check: &Check, reset: bool) -> bool {
    let (i, color, tip) = match check {
        Check::Empty => (icon::WARNING_CIRCLE, AMBER, hint),
        Check::Ok(m) => (icon::CHECK_CIRCLE, theme::GREEN, m.as_str()),
        Check::Bad(m) => (icon::X_CIRCLE, RED, m.as_str()),
    };
    let row = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
    // From the right, so that the text box takes what is left.
    let clicked = ui
        .allocate_ui_with_layout(
            row,
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                let clicked = reset
                    && theme::row_button(ui, icon::ARROW_COUNTER_CLOCKWISE, theme::TIMER_WIDTH)
                        .on_hover_text(help::RESET)
                        .clicked();
                ui.add_sized(
                    [18.0, 18.0],
                    egui::Label::new(RichText::new(i).color(color)),
                )
                .on_hover_text(tip);
                ui.add(
                    egui::TextEdit::singleline(text)
                        .font(egui::TextStyle::Monospace)
                        .hint_text(hint)
                        .align(egui::Align2::LEFT_CENTER)
                        .min_size(egui::vec2(0.0, row.y))
                        .desired_width(f32::INFINITY),
                )
                .on_hover_text(hint);
                clicked
            },
        )
        .inner;
    if let Check::Bad(_) = check {
        check_badge(ui, check);
    }
    clicked
}

/// Outlines `r` when the Guide window asks for it (`on`).
fn mark(ui: &egui::Ui, r: &egui::Response, on: bool) {
    if on {
        let stroke = egui::Stroke::new(2.0, AMBER);
        ui.painter()
            .rect_stroke(r.rect.expand(2.0), 5.0, stroke, egui::StrokeKind::Outside);
    }
}

/// The left panel of a tab.
fn side_panel(ui: &mut egui::Ui, id: &'static str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Panel::left(id)
        .resizable(false)
        .exact_size(SIDE_WIDTH + 24.0)
        .frame(
            egui::Frame::new()
                .inner_margin(Margin::symmetric(12, 8))
                .fill(ui.visuals().panel_fill),
        )
        .show(ui, |ui| {
            let out = egui::ScrollArea::vertical().show(ui, add);
            #[cfg(test)]
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    egui::Id::unique("side"),
                    (out.content_size.y, out.inner_rect.height()),
                )
            });
            #[cfg(not(test))]
            let _ = out;
        });
}

impl CalcApp {
    fn handle_clicks(&mut self, w: Which, c: &FieldClicks) {
        if c.load
            && let Some(p) = pick_open()
        {
            self.s.load(w, &p);
        }
        if c.save
            && let Some(p) = pick_save(&format!("{}.pem", w.file_stem()))
        {
            self.s.save(w, &p);
        }
    }

    // ---- KEM tab ----------------------------------------------------------------

    fn setup_card(&mut self, ui: &mut egui::Ui) {
        theme::side_card(ui, |ui| {
            theme::section(ui, "1   SETUP");
            let mut alg = self.s.alg.clone();
            let on = self.spot_on(Spot::Algorithm);
            theme::named_row(ui, "Algorithm", |ui, w| {
                let r = egui::ComboBox::from_id_salt("alg")
                    .selected_text(&alg)
                    .width(w)
                    .height(theme::LIST_HEIGHT)
                    .truncate()
                    .show_ui(ui, |ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        for n in menu_order(SINGLE_KEMS.to_vec()) {
                            ui.selectable_value(&mut alg, n.to_string(), n);
                        }
                    })
                    .response
                    .on_hover_text(format!("{}\n{}", self.s.alg, help::ALGORITHM));
                mark(ui, &r, on);
            });
            if alg != self.s.alg {
                self.s.set_alg(&alg);
            }
            if let Some(z) = self.s.sizes() {
                let exp = z
                    .expanded_secret_key
                    .map_or_else(String::new, |e| format!("/{e}"));
                ui.label(
                    RichText::new(format!(
                        "pk {} · sk {}{exp} · ct {} · ss {} B",
                        z.public_key, z.secret_key, z.ciphertext, z.shared_key
                    ))
                    .small()
                    .weak(),
                );
            }
            self.role_row(ui);
        });
    }

    fn role_row(&mut self, ui: &mut egui::Ui) {
        let options = [
            (Role::Both, "Both", help::ROLE_BOTH),
            (Role::Sender, "Sender", help::ROLE_SENDER),
            (Role::Receiver, "Receiver", help::ROLE_RECEIVER),
        ];
        let on = self.spot_on(Spot::Role);
        theme::named_row(ui, "Role", |ui, w| {
            let r = ui
                .scope(|ui| theme::segmented_tips(ui, &mut self.s.role, &options, w))
                .response;
            mark(ui, &r, on);
        });
    }

    /// One action per row: `[button] [how] [timer]`, and an input under it when needed.
    fn action_row(&mut self, ui: &mut egui::Ui, a: Action) {
        let tip = match a {
            Action::Keygen => help::KEYGEN,
            Action::Encap => help::ENCAP,
            _ => help::DECAP,
        };
        let (button, how, timer) = match a {
            Action::Keygen => (Spot::KeyGen, Spot::KeySource, Spot::TimeKeyGen),
            Action::Encap => (Spot::Encap, Spot::EncapInput, Spot::TimeEncap),
            _ => (Spot::Decap, Spot::Decap, Spot::TimeDecap),
        };
        let on = [self.spot_on(button), self.spot_on(how), self.spot_on(timer)];
        ui.horizontal(|ui| {
            let r = theme::row_primary(ui, action_icon(a), a.label()).on_hover_text(tip);
            mark(ui, &r, on[0]);
            if r.clicked() {
                self.s.run(a);
            }
            let w = ui.available_width() - theme::TIMER_WIDTH - ui.spacing().item_spacing.x;
            match a {
                Action::Keygen => {
                    let o = [(false, "Rand", help::RANDOM), (true, "Seed", help::SEED)];
                    let r = ui
                        .scope(|ui| theme::segmented_tips(ui, &mut self.s.use_seed, &o, w))
                        .response;
                    mark(ui, &r, on[1]);
                }
                Action::Encap => {
                    let o = [
                        (false, "Rand m", help::RANDOM_M),
                        (true, "Fix m", help::FIXED_M),
                    ];
                    let r = ui
                        .scope(|ui| theme::segmented_tips(ui, &mut self.s.fixed_m, &o, w))
                        .response;
                    mark(ui, &r, on[1]);
                }
                _ => {
                    ui.allocate_space(egui::vec2(w, 0.0));
                }
            }
            let r =
                theme::row_button(ui, icon::TIMER, theme::TIMER_WIDTH).on_hover_text(help::MEASURE);
            mark(ui, &r, on[2]);
            if r.clicked() {
                self.s.measure(a);
            }
        });
        if a == Action::Keygen && self.s.use_seed {
            let c = self.s.check_seed();
            if hex_input(ui, &mut self.s.seed, "CTR_DRBG seed, 48 B hex", &c, true) {
                self.s.seed = crate::session::DEFAULT_SEED.into();
            }
        }
        if a == Action::Encap && self.s.fixed_m {
            let c = self.s.check_m();
            let n = crate::session::m_len(&self.s.alg);
            let hint = if self.s.alg.contains('+') {
                format!("m ({} B) ‖ ephemeral P-256 secret (32 B), hex", n - 32)
            } else {
                format!("m, {n} B hex")
            };
            if hex_input(ui, &mut self.s.m, &hint, &c, true) {
                self.s.m = crate::session::default_m(&self.s.alg);
            }
        }
    }

    /// The experiments that damage a ciphertext, side by side.
    fn flip_row(&mut self, ui: &mut egui::Ui, flips: &[Action], hybrid: bool) {
        ui.horizontal(|ui| {
            #[allow(clippy::cast_precision_loss)]
            let n = flips.len() as f32;
            let w = (ui.available_width() - ui.spacing().item_spacing.x * (n - 1.0)) / n;
            for &a in flips {
                let (label, tip) = match a {
                    Action::FlipCt if hybrid => ("Flip ct_PQ", help::FLIP_CT_PQ),
                    Action::FlipCt => (a.label(), help::FLIP_CT),
                    _ => (a.label(), help::FLIP_EPH),
                };
                let spot = if a == Action::FlipCt {
                    Spot::FlipCt
                } else {
                    Spot::FlipEph
                };
                let on = self.spot_on(spot);
                let r = theme::row_button(ui, &format!("{}  {label}", action_icon(a)), w)
                    .on_hover_text(tip);
                mark(ui, &r, on);
                if r.clicked() {
                    self.s.run(a);
                }
            }
        });
    }

    fn side(&mut self, ui: &mut egui::Ui, hybrid: bool) {
        if hybrid {
            self.hybrid_setup_card(ui);
        } else {
            self.setup_card(ui);
        }
        theme::actions_title(ui, &mut self.s.repeat);
        let actions = if hybrid {
            self.s.role.hybrid_actions()
        } else {
            self.s.role.actions()
        };
        let (main, flips): (Vec<_>, Vec<_>) = actions.iter().partition(|a| a.measurable());
        theme::side_card(ui, |ui| {
            for a in main {
                self.action_row(ui, a);
            }
            if !flips.is_empty() {
                self.flip_row(ui, &flips, hybrid);
            }
        });
        self.guide_button(ui);
    }

    fn view_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("View").weak());
            let mut enc = self.s.enc;
            theme::segmented_tips(
                ui,
                &mut enc,
                &[
                    (Encoding::Hex, "hex", help::ENC_HEX),
                    (Encoding::Base64, "base64", help::ENC_B64),
                    (Encoding::Pem, "PEM", help::ENC_PEM),
                ],
                240.0,
            );
            if enc != self.s.enc {
                self.s.set_encoding(enc);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.secrets_button(ui);
            });
        });
    }

    fn value_card(&mut self, ui: &mut egui::Ui, w: Which) {
        let check = self.s.check(w);
        let show = self.s.show_secrets;
        let mut clicks = FieldClicks::default();
        theme::card(ui, |ui| {
            let f = self.s.field(w);
            let masked = f.masked(show);
            ui.horizontal(|ui| {
                theme::title(ui, field_icon(w), w.title());
                check_badge(ui, &check);
                clicks = field_buttons(ui, true, masked, f.text.as_str());
            });
            let f = self.s.field_mut(w);
            if masked {
                ui.add(
                    egui::TextEdit::singleline(&mut f.text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .password(true),
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt(w.title())
                    .max_height(VALUE_HEIGHT)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut f.text)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                    });
            }
        });
        self.handle_clicks(w, &clicks);
        ui.add_space(6.0);
    }

    fn shared_key_card(&mut self, ui: &mut egui::Ui) {
        let show = self.s.show_secrets;
        let (m, e) = (self.s.ss_match(), self.s.expected_match());
        let mut clicked = Vec::new();
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                theme::title(ui, icon::HANDSHAKE, "Shared key");
                match m {
                    Some(true) => theme::badge(ui, true, "sender = receiver"),
                    Some(false) => theme::badge(ui, false, "sender ≠ receiver"),
                    None => {}
                }
                match e {
                    Some(true) => theme::badge(ui, true, "= expected"),
                    Some(false) => theme::badge(ui, false, "≠ expected"),
                    None => {}
                }
            });
            ui.label(
                RichText::new(
                    "Nobody picks the shared key: encapsulation derives it from random m and pk, \
                     and decapsulation recovers it from ct. Choose Fix m next to Encap to reproduce it.",
                )
                .small()
                .weak(),
            );
            ui.add_space(2.0);
            for &w in self.s.role.shared_keys() {
                let check = self.s.check(w);
                let expected = w == Which::SsExpected;
                ui.horizontal(|ui| {
                    let r = ui.label(w.title());
                    if expected {
                        r.clone().on_hover_text(help::EXPECTED);
                    }
                    ui.add_space((80.0 - r.rect.width()).max(0.0));
                    let tw = ui.available_width() - if expected { 104.0 } else { 70.0 };
                    let f = self.s.field_mut(w);
                    let masked = f.masked(show);
                    let hint = if expected {
                        "optional: paste a value to compare"
                    } else {
                        "computed"
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut f.text)
                            .font(egui::TextStyle::Monospace)
                            .hint_text(hint)
                            .interactive(expected)
                            .desired_width(tw)
                            .password(masked),
                    );
                    let c = field_buttons(ui, expected, masked, self.s.field(w).text.as_str());
                    clicked.push((w, c));
                });
                if let Check::Bad(_) = check {
                    ui.horizontal(|ui| {
                        ui.add_space(88.0);
                        check_badge(ui, &check);
                    });
                }
            }
        });
        for (w, c) in clicked {
            self.handle_clicks(w, &c);
        }
    }

    fn kem(&mut self, ui: &mut egui::Ui) {
        self.s.ensure_single();
        side_panel(ui, "kem_side", |ui| self.side(ui, false));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(Margin::same(12))
                    .fill(ui.visuals().window_fill),
            )
            .show(ui, |ui| {
                self.view_bar(ui);
                ui.add_space(6.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for &w in self.s.role.fields() {
                        self.value_card(ui, w);
                    }
                    self.shared_key_card(ui);
                });
            });
    }

    // ---- Hybrid tab ---------------------------------------------------------------

    fn hybrid_setup_card(&mut self, ui: &mut egui::Ui) {
        let Some((pq, kdf)) = self.s.hybrid_parts() else {
            return;
        };
        theme::side_card(ui, |ui| {
            theme::section(ui, "1   SETUP");
            let mut new_pq = pq.clone();
            let on = self.spot_on(Spot::Algorithm);
            theme::named_row(ui, "P-256  +", |ui, w| {
                let r = egui::ComboBox::from_id_salt("hy_pq")
                    .selected_text(&new_pq)
                    .width(w)
                    .height(theme::LIST_HEIGHT)
                    .show_ui(ui, |ui| {
                        for n in menu_order(SINGLE_KEMS.to_vec()) {
                            ui.selectable_value(&mut new_pq, n.to_string(), n);
                        }
                    })
                    .response
                    .on_hover_text(help::PQC_KEM);
                mark(ui, &r, on);
            });
            let mut new_kdf = kdf;
            let kdfs = [
                (Kdf::HkdfSha256, "HKDF", help::KDF_HKDF),
                (Kdf::OneStepSha256, "One-step", help::KDF_ONESTEP),
            ];
            theme::named_row(ui, "KDF", |ui, w| {
                theme::segmented_tips(ui, &mut new_kdf, &kdfs, w)
            });
            if new_pq != pq || new_kdf != kdf {
                self.s.set_hybrid(&new_pq, new_kdf);
            }
            if let Some(z) = self.s.sizes() {
                ui.label(
                    RichText::new(format!(
                        "pk {} · sk {} · ct {} · ss {} B",
                        z.public_key, z.secret_key, z.ciphertext, z.shared_key
                    ))
                    .small()
                    .weak(),
                );
            }
            self.role_row(ui);
        });
    }

    fn hybrid_view_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("View").weak());
            let mut enc = self.s.enc;
            theme::segmented_tips(
                ui,
                &mut enc,
                &[
                    (Encoding::Hex, "hex", help::ENC_HEX),
                    (Encoding::Base64, "base64", help::ENC_B64),
                    (Encoding::Pem, "PEM", help::ENC_PEM),
                ],
                240.0,
            );
            if enc != self.s.enc {
                self.s.set_encoding(enc);
            }
            ui.add_space(8.0);
            let c = self.s.hy.compare_kdf;
            let b =
                egui::Button::new(format!("{}  Compare KDFs", icon::ARROWS_LEFT_RIGHT)).selected(c);
            let on = self.spot_on(Spot::CompareKdfs);
            let r = ui.add(b).on_hover_text(help::COMPARE_KDFS);
            mark(ui, &r, on);
            if r.clicked() {
                self.s.hy.compare_kdf = !c;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.secrets_button(ui);
            });
        });
    }

    fn secrets_button(&mut self, ui: &mut egui::Ui) {
        let (i, t) = if self.s.show_secrets {
            (icon::EYE, "Secrets shown")
        } else {
            (icon::EYE_SLASH, "Secrets hidden")
        };
        let b = egui::Button::new(format!("{i}  {t}")).selected(self.s.show_secrets);
        if ui.add(b).on_hover_text(help::SECRETS).clicked() {
            self.s.show_secrets = !self.s.show_secrets;
        }
    }

    fn hy_cell(ui: &mut egui::Ui, c: &hybrid_view::Cell, show: bool, id: &str, width: f32) {
        ui.vertical(|ui| {
            ui.set_width(width);
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal(|ui| {
                ui.label(RichText::new(&c.formula).monospace().small().weak());
                if let Some(t) = c.took {
                    ui.label(
                        RichText::new(format!("{} {:.3} ms", icon::TIMER, t.as_secs_f64() * 1e3))
                            .small()
                            .color(ACCENT),
                    );
                }
            });
            if c.values.is_empty() {
                ui.label(RichText::new("—").weak());
            }
            for v in &c.values {
                let masked = v.secret && !show;
                let key = ui.make_persistent_id((id, v.label));
                let open = ui
                    .ctx()
                    .data_mut(|d| *d.get_temp_mut_or_default::<bool>(key));
                let long = v.bytes.len() > 32;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let lock = if v.secret {
                        format!("{} ", icon::LOCK_KEY)
                    } else {
                        String::new()
                    };
                    ui.label(
                        RichText::new(format!("{lock}{} · {} B", v.label, v.bytes.len()))
                            .small()
                            .strong(),
                    );
                    if masked {
                        ui.label(RichText::new("•••••••• masked").monospace().small().weak());
                        return;
                    }
                    let b = egui::Button::new(RichText::new(icon::COPY).small()).frame(false);
                    if ui.add(b).on_hover_text("Copy (hex)").clicked() {
                        ui.ctx().copy_text(hex::encode(&v.bytes));
                    }
                    if long {
                        let (i, tip) = if open {
                            (icon::CARET_UP, "Show less")
                        } else {
                            (icon::CARET_DOWN, "Show all")
                        };
                        let b =
                            egui::Button::new(RichText::new(i).small().color(ACCENT)).frame(false);
                        if ui.add(b).on_hover_text(tip).clicked() {
                            ui.ctx().data_mut(|d| d.insert_temp(key, !open));
                        }
                    }
                    if !long || !open {
                        ui.add(
                            egui::Label::new(
                                RichText::new(hex::encode(&v.bytes)).monospace().small(),
                            )
                            .truncate(),
                        );
                    }
                });
                if !masked && long && open {
                    egui::ScrollArea::vertical()
                        .id_salt(key)
                        .max_height(96.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(hex::encode(&v.bytes)).monospace().small(),
                                )
                                .wrap(),
                            );
                        });
                }
            }
        });
    }

    fn hybrid_steps(&mut self, ui: &mut egui::Ui) {
        if let Some(e) = &self.s.hy.recv_err {
            egui::Frame::new()
                .fill(theme::soft(RED, 24))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("{}  Receiver failed: {e}", icon::X_CIRCLE))
                            .color(RED),
                    );
                });
            ui.add_space(4.0);
        }
        let rows = hybrid_view::rows(&self.s);
        let show = self.s.show_secrets;
        let (step_w, res_w) = (110.0, 130.0);
        let col_w = ((ui.available_width() - step_w - res_w - 60.0) / 2.0).max(200.0);
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [step_w, 18.0],
                    egui::Label::new(RichText::new("Step").small().weak()),
                );
                ui.add_sized(
                    [col_w, 18.0],
                    egui::Label::new(
                        RichText::new(format!("{}  Sender", icon::PAPER_PLANE_TILT)).strong(),
                    ),
                );
                ui.add_sized(
                    [col_w, 18.0],
                    egui::Label::new(RichText::new(format!("{}  Receiver", icon::TRAY)).strong()),
                );
                ui.add_sized(
                    [res_w, 18.0],
                    egui::Label::new(RichText::new("Result").small().weak()),
                );
            });
            for (i, row) in rows.iter().enumerate() {
                ui.separator();
                let highlight = i == 5;
                let frame = if highlight {
                    egui::Frame::new().fill(theme::soft(ACCENT, 14))
                } else {
                    egui::Frame::new()
                };
                frame
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(0, 2))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.vertical(|ui| {
                                ui.set_width(step_w);
                                ui.label(RichText::new(row.step).strong().color(ACCENT));
                                if i == 5
                                    && let Some((_, k)) = self.s.hybrid_parts()
                                {
                                    ui.label(
                                        RichText::new(hybrid_view::kdf_title(k)).small().weak(),
                                    );
                                }
                            });
                            Self::hy_cell(ui, &row.sender, show, &format!("s{i}"), col_w);
                            Self::hy_cell(ui, &row.receiver, show, &format!("r{i}"), col_w);
                            ui.vertical(|ui| {
                                ui.set_width(res_w);
                                match &row.verdict {
                                    hybrid_view::Verdict::Same(n) => {
                                        theme::badge(ui, true, &format!("{n} same"))
                                    }
                                    hybrid_view::Verdict::Differs(n) => {
                                        theme::badge(ui, false, &format!("{n} differs"))
                                    }
                                    hybrid_view::Verdict::Info(t) => {
                                        ui.label(RichText::new(*t).small().weak());
                                    }
                                    hybrid_view::Verdict::Pending => {
                                        ui.label(RichText::new("—").weak());
                                    }
                                }
                            });
                        });
                    });
            }
        });
    }

    fn hybrid(&mut self, ui: &mut egui::Ui) {
        self.s.ensure_hybrid();
        side_panel(ui, "hy_side", |ui| self.side(ui, true));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(Margin::same(12))
                    .fill(ui.visuals().window_fill),
            )
            .show(ui, |ui| {
                self.hybrid_view_bar(ui);
                ui.add_space(6.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::CollapsingHeader::new(RichText::new(format!(
                        "{}  Inputs: keys and ciphertext (load, save)",
                        icon::FOLDER_OPEN
                    )))
                    .default_open(false)
                    .show(ui, |ui| {
                        for &w in self.s.role.fields() {
                            self.value_card(ui, w);
                        }
                    })
                    .header_response
                    .on_hover_text(help::INPUTS);
                    ui.add_space(4.0);
                    self.hybrid_steps(ui);
                    ui.add_space(6.0);
                    self.shared_key_card(ui);
                });
            });
    }

    // ---- Vectors and KAT tab --------------------------------------------------------

    fn vk_side(&mut self, ui: &mut egui::Ui) {
        theme::side_card(ui, |ui| {
            theme::section(ui, "1   SOURCE");
            let w = ui.available_width();
            let before = self.vk_source;
            let on = self.spot_on(Spot::Source);
            let r = ui
                .scope(|ui| {
                    theme::segmented_tips(
                        ui,
                        &mut self.vk_source,
                        &[
                            (VkSource::Kat, "Official KAT", help::SRC_KAT),
                            (VkSource::Vectors, "Test vectors", help::SRC_VECTORS),
                        ],
                        w,
                    );
                })
                .response;
            mark(ui, &r, on);
            if self.vk_source != before {
                self.vk_shown = self.vk_source.shown();
            }
            match self.vk_source {
                VkSource::Kat => {
                    let mut alg = self.kat_alg.clone();
                    theme::named_row(ui, "Algorithm", |ui, w| {
                        egui::ComboBox::from_id_salt("katalg")
                            .selected_text(&alg)
                            .width(w)
                            .height(theme::LIST_HEIGHT)
                            .show_ui(ui, |ui| {
                                for n in kat_algorithms() {
                                    ui.selectable_value(&mut alg, n.to_string(), n);
                                }
                            })
                            .response
                            .on_hover_text(help::KAT_ALG);
                    });
                    if alg != self.kat_alg {
                        self.kat_rsp = kat_file(&alg).unwrap_or_default().into();
                        self.kat_alg = alg;
                    }
                    theme::named_row(ui, "KAT file", |ui, w| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.kat_rsp)
                                .align(egui::Align2::LEFT_CENTER)
                                .min_size(egui::vec2(0.0, 26.0))
                                .desired_width(w - 28.0 - 14.0)
                                .font(egui::TextStyle::Small),
                        )
                        .on_hover_text(format!(
                            "{}\n{}",
                            self.kat_rsp,
                            help::KAT_RSP
                        ));
                        if theme::icon_button(ui, icon::FOLDER_OPEN, "Pick another KAT file")
                            .clicked()
                            && let Some(p) = pick_open()
                        {
                            self.kat_rsp = p.display().to_string();
                        }
                    });
                    let records = [
                        (false, "First 10", help::FIRST_10),
                        (true, "All 100", help::ALL_100),
                    ];
                    theme::named_row(ui, "Records", |ui, w| {
                        theme::segmented_tips(ui, &mut self.kat_all, &records, w)
                    });
                }
                VkSource::Vectors => {
                    let on = self.spot_on(Spot::Folder);
                    theme::named_row(ui, "Folder", |ui, w| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vectors_dir)
                                .align(egui::Align2::LEFT_CENTER)
                                .min_size(egui::vec2(0.0, 26.0))
                                .desired_width(w - 28.0 - 14.0)
                                .font(egui::TextStyle::Small),
                        )
                        .on_hover_text(format!(
                            "{}\n{}",
                            self.vectors_dir,
                            help::VEC_FOLDER
                        ));
                        let r = theme::icon_button(ui, icon::FOLDER_OPEN, "Pick a folder");
                        mark(ui, &r, on);
                        if r.clicked()
                            && let Some(p) = pick_folder()
                        {
                            self.vectors_dir = p.display().to_string();
                        }
                    });
                }
            }
        });
        theme::section(ui, "2   ACTIONS");
        theme::side_card(ui, |ui| self.vk_actions(ui));
        self.guide_button(ui);
    }

    /// Once per frame, on every tab: a check may end while another tab is open.
    fn check_tick(&mut self, ctx: &egui::Context) {
        if let Some(CheckTask::Kat { .. }) = self.s.check_tick() {
            self.kat_open = self
                .s
                .kat
                .as_ref()
                .and_then(|k| k.rows.iter().position(|r| !r.bad.is_empty()));
        }
        if self.s.check.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// While a check runs, its button shows the progress and stops it.
    fn vk_actions(&mut self, ui: &mut egui::Ui) {
        let w = ui.available_width();
        if let Some(job) = &self.s.check {
            let (done, total) = job.progress();
            let stop = format!("Stop · {done} / {total}");
            let all = matches!(job.task, CheckTask::All { .. });
            let first = if self.vk_source == VkSource::Kat {
                "Run KAT"
            } else {
                "Check"
            };
            if all {
                ui.add_enabled_ui(false, |ui| theme::primary(ui, icon::PLAY, first, w));
            }
            let b = theme::secondary(ui, icon::STOP, &stop, w);
            if b.on_hover_text(help::STOP_CHECK).clicked() {
                job.stop();
            }
            if !all {
                ui.add_enabled_ui(false, |ui| {
                    theme::secondary(ui, icon::CHECKS, "Run all (regression)", w)
                });
            }
            return;
        }
        match self.vk_source {
            VkSource::Kat => {
                let on = self.spot_on(Spot::RunKat);
                let r = theme::primary(ui, icon::PLAY, "Run KAT", w).on_hover_text(help::RUN_KAT);
                mark(ui, &r, on);
                if r.clicked() {
                    let (alg, rsp) = (self.kat_alg.clone(), PathBuf::from(&self.kat_rsp));
                    self.s.kat = None;
                    self.s.check_start(CheckTask::Kat {
                        alg,
                        file: rsp,
                        limit: (!self.kat_all).then_some(10),
                    });
                    self.vk_shown = VkShown::Kat;
                }
            }
            VkSource::Vectors => {
                let on = self.spot_on(Spot::Check);
                let r = theme::primary(ui, icon::PLAY, "Check", w).on_hover_text(help::CHECK);
                mark(ui, &r, on);
                if r.clicked() {
                    let d = PathBuf::from(&self.vectors_dir);
                    self.s.vectors.clear();
                    self.s.check_start(CheckTask::Vectors(d));
                    self.vk_shown = VkShown::Vectors;
                }
            }
        }
        let on = self.spot_on(Spot::RunAll);
        let r = theme::secondary(ui, icon::CHECKS, "Run all (regression)", w)
            .on_hover_text(help::RUN_ALL);
        mark(ui, &r, on);
        if r.clicked() {
            let d = PathBuf::from(&self.vectors_dir);
            self.s.regression.clear();
            self.s.vectors.clear();
            self.s.check_start(CheckTask::All {
                vectors: d,
                base: ".".into(),
                records: 10,
            });
            self.vk_shown = VkShown::All;
        }
    }

    fn metric(ui: &mut egui::Ui, w: f32, label: &str, value: &str, color: Option<Color32>) {
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(w - 20.0);
                ui.label(RichText::new(label).small().weak());
                let t = RichText::new(value).size(18.0).strong();
                ui.label(if let Some(c) = color { t.color(c) } else { t });
            });
    }

    fn match_badge(ui: &mut egui::Ui, ok: bool, bad: &str) {
        let (c, t) = if ok { (theme::GREEN, "ok") } else { (RED, bad) };
        egui::Frame::new()
            .fill(theme::soft(c, 28))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::symmetric(6, 1))
            .show(ui, |ui| {
                ui.label(RichText::new(t).small().color(c));
            })
            .response
            .on_hover_text(help::BADGE);
    }

    fn diff_view(ui: &mut egui::Ui, row: &KatRow) {
        egui::Frame::new()
            .fill(theme::soft(RED, 14))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for n in &row.bad {
                    let (e, g) = row.data.pair(n);
                    let Some(d) = first_diff(e, g) else { continue };
                    let name = if row.data.is_hash(n) {
                        format!("SHA-256 of {n}")
                    } else {
                        (*n).to_string()
                    };
                    ui.label(
                        RichText::new(format!(
                            "{name} · {} B · first difference at byte {} ({} differing byte{})",
                            e.len(),
                            d.at,
                            d.count,
                            if d.count == 1 { "" } else { "s" }
                        ))
                        .strong(),
                    );
                    let lo = d.at.saturating_sub(6);
                    for (who, b, c) in [("expected", e, theme::GREEN), ("computed", g, RED)] {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.add_sized(
                                [80.0, 16.0],
                                egui::Label::new(RichText::new(who).small().weak()),
                            );
                            let hex_of = |r: std::ops::Range<usize>| {
                                b.get(r).map_or_else(String::new, |s| {
                                    s.iter().map(|x| format!("{x:02x} ")).collect()
                                })
                            };
                            let lead = if lo > 0 { "… " } else { "" };
                            ui.label(
                                RichText::new(format!("{lead}{}", hex_of(lo..d.at))).monospace(),
                            );
                            let mid = b
                                .get(d.at)
                                .map_or_else(|| "--".to_string(), |x| format!("{x:02x}"));
                            ui.label(
                                RichText::new(mid)
                                    .monospace()
                                    .color(c)
                                    .background_color(theme::soft(c, 40)),
                            );
                            let end = (d.at + 7).min(b.len());
                            ui.label(
                                RichText::new(format!(" {}…", hex_of(d.at + 1..end))).monospace(),
                            );
                        });
                    }
                    ui.add_space(4.0);
                }
                ui.label(RichText::new(diagnose(&row.bad)).color(RED));
            });
    }

    /// In place of results: that a check is running, or how to get them.
    fn nothing_yet(&self, ui: &mut egui::Ui, how: &str) {
        match &self.s.check {
            None => {
                ui.label(RichText::new(how).weak());
            }
            Some(job) => {
                let (done, total) = job.progress();
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Running: {done} of {total}"));
                });
            }
        }
    }

    fn kat_results(&mut self, ui: &mut egui::Ui) {
        let Some(k) = self.s.kat.clone() else {
            self.nothing_yet(ui, "Run KAT to see the records here.");
            return;
        };
        let w = (ui.available_width() - 24.0) / 3.0;
        ui.horizontal(|ui| {
            let all_ok = k.passed() == k.rows.len();
            Self::metric(
                ui,
                w,
                &format!("Passed · {}", k.alg),
                &format!("{} / {}", k.passed(), k.rows.len()),
                Some(if all_ok { theme::GREEN } else { RED }),
            );
            let med = k.median().map_or_else(
                || "-".into(),
                |d| format!("{:.3} ms", d.as_secs_f64() * 1e3),
            );
            Self::metric(ui, w, "Per record (median)", &med, None);
            let first = k.first_failure().map_or_else(
                || "none".into(),
                |r| format!("count {} · {}", r.data.count(), r.bad.join(", ")),
            );
            Self::metric(
                ui,
                w,
                "First failure",
                &first,
                k.first_failure().map(|_| RED),
            );
        });
        ui.add_space(6.0);
        theme::card(ui, |ui| {
            const COUNT_W: f32 = 56.0;
            const VALUE_W: f32 = 70.0;
            const TIME_W: f32 = 80.0;
            let names = k.rows.first().map_or(&[][..], |r| r.data.names());
            let heads = std::iter::once(("count", COUNT_W))
                .chain(names.iter().map(|n| (*n, VALUE_W)))
                .chain(std::iter::once(("time", TIME_W)));
            ui.horizontal(|ui| {
                for (h, wd) in heads {
                    cell(ui, wd, |ui| {
                        ui.add(egui::Label::new(RichText::new(h).small().weak()));
                    });
                }
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("katrows")
                .show(ui, |ui| {
                    for (i, row) in k.rows.iter().enumerate() {
                        let failed = !row.bad.is_empty();
                        let frame = if failed {
                            egui::Frame::new().fill(theme::soft(RED, 18))
                        } else {
                            egui::Frame::new()
                        };
                        frame.corner_radius(CornerRadius::same(4)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                cell(ui, COUNT_W, |ui| {
                                    ui.label(
                                        RichText::new(row.data.count().to_string()).monospace(),
                                    );
                                });
                                for n in names {
                                    ui.allocate_ui(egui::vec2(VALUE_W, 22.0), |ui| {
                                        ui.set_width(VALUE_W);
                                        Self::match_badge(
                                            ui,
                                            !row.bad.contains(n),
                                            if *n == "verify" { "fails" } else { "differs" },
                                        );
                                    });
                                }
                                ui.add_sized(
                                    [TIME_W, 22.0],
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{:.3}",
                                            row.took.as_secs_f64() * 1e3
                                        ))
                                        .monospace()
                                        .weak(),
                                    ),
                                );
                                if failed {
                                    let open = self.kat_open == Some(i);
                                    let t = format!(
                                        "{}  Diff",
                                        if open {
                                            icon::CARET_UP
                                        } else {
                                            icon::CARET_DOWN
                                        }
                                    );
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new(t).color(RED))
                                                .frame(false),
                                        )
                                        .on_hover_text(help::DIFF)
                                        .clicked()
                                    {
                                        self.kat_open = if open { None } else { Some(i) };
                                    }
                                }
                                let (to, label, tip) = match row.data {
                                    KatData::Kem(..) => {
                                        (Tab::Kem, "Open in KEM", help::OPEN_IN_KEM)
                                    }
                                    KatData::Sig(..) => (
                                        Tab::Signature,
                                        "Open in Signature",
                                        help::OPEN_IN_SIGNATURE,
                                    ),
                                };
                                let t =
                                    RichText::new(format!("{}  {label}", icon::ARROW_SQUARE_OUT))
                                        .small()
                                        .color(ACCENT);
                                if ui
                                    .add(egui::Button::new(t).frame(false))
                                    .on_hover_text(tip)
                                    .clicked()
                                {
                                    if to == Tab::Kem {
                                        self.s.open_kat_record(i);
                                    } else {
                                        self.s.open_sig_kat_record(i);
                                    }
                                    self.tab = to;
                                }
                            });
                        });
                        if failed && self.kat_open == Some(i) {
                            Self::diff_view(ui, row);
                        }
                    }
                });
        });
    }

    fn vector_results(&self, ui: &mut egui::Ui) {
        if self.s.vectors.is_empty() {
            self.nothing_yet(ui, "Check a folder to see the vectors here.");
            return;
        }
        let good = self
            .s
            .vectors
            .iter()
            .filter(|r| r.result.as_ref().is_ok_and(VectorReport::passed))
            .count();
        let w = (ui.available_width() - 12.0) / 2.0;
        ui.horizontal(|ui| {
            let all = self.s.vectors.len();
            Self::metric(
                ui,
                w,
                "Folders passed",
                &format!("{good} / {all}"),
                Some(if good == all { theme::GREEN } else { RED }),
            );
            let first = self
                .s
                .vectors
                .iter()
                .find(|r| !r.result.as_ref().is_ok_and(VectorReport::passed))
                .map_or_else(|| "none".to_string(), |r| r.name.clone());
            Self::metric(ui, w, "First failure", &first, (good != all).then_some(RED));
        });
        ui.add_space(6.0);
        theme::card(ui, |ui| {
            let cols = [260.0, 220.0, 90.0, 90.0, 90.0];
            ui.horizontal(|ui| {
                for (h, wd) in ["folder", "algorithm", "answer", "seed → pk", "round trip"]
                    .iter()
                    .zip(cols)
                {
                    cell(ui, wd, |ui| {
                        ui.add(egui::Label::new(RichText::new(*h).small().weak()));
                    });
                }
            });
            ui.separator();
            for r in &self.s.vectors {
                ui.horizontal(|ui| {
                    cell(ui, cols[0], |ui| {
                        ui.add(egui::Label::new(RichText::new(&r.name).monospace()).truncate());
                    });
                    cell(ui, cols[1], |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&r.alg).monospace().weak()).truncate(),
                        );
                    });
                    match &r.result {
                        Ok(rep) => {
                            for (j, b) in [rep.answer, rep.keygen_pk, rep.round_trip]
                                .into_iter()
                                .enumerate()
                            {
                                ui.allocate_ui(egui::vec2(cols[j + 2], 22.0), |ui| {
                                    ui.set_width(cols[j + 2]);
                                    Self::match_badge(ui, b, "fails");
                                });
                            }
                        }
                        Err(e) => {
                            ui.label(RichText::new(e).color(RED));
                        }
                    }
                });
            }
        });
    }

    fn regression_results(&self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            theme::title(ui, icon::CHECKS, "Run all (regression)");
            ui.add_space(4.0);
            for r in &self.s.regression {
                ui.horizontal(|ui| {
                    cell(ui, 360.0, |ui| {
                        ui.add(egui::Label::new(RichText::new(&r.name).monospace()).truncate());
                    });
                    match &r.error {
                        Some(e) => theme::badge(ui, false, e),
                        None => theme::badge(
                            ui,
                            r.passed == r.checked,
                            &format!("{}/{} passed", r.passed, r.checked),
                        ),
                    }
                });
            }
        });
    }

    fn vectors(&mut self, ui: &mut egui::Ui) {
        side_panel(ui, "vk_side", |ui| self.vk_side(ui));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(Margin::same(12))
                    .fill(ui.visuals().window_fill),
            )
            .show(ui, |ui| match self.vk_shown {
                VkShown::Kat => self.kat_results(ui),
                VkShown::Vectors => self.vector_results(ui),
                VkShown::All => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        self.regression_results(ui);
                        ui.add_space(8.0);
                        self.vector_results(ui);
                    });
                }
            });
    }

    // ---- Docs tab -------------------------------------------------------------------

    fn docs(ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            theme::card(ui, |ui| {
                theme::title(ui, icon::CUBE, "Algorithms");
                ui.label(
                    RichText::new("Sizes in bytes. sk = seed form (calculator format), sk(exp) = expanded C/KAT form; both are accepted.")
                        .weak(),
                );
                ui.add_space(4.0);
                egui::Grid::new("algs").striped(true).num_columns(6).spacing([24.0, 4.0]).show(ui, |ui| {
                    for h in ["name", "pk", "sk", "sk(exp)", "ct", "ss"] {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for (n, s) in algorithm_table() {
                        ui.monospace(n);
                        ui.monospace(s.public_key.to_string());
                        ui.monospace(s.secret_key.to_string());
                        ui.monospace(s.expanded_secret_key.map_or_else(|| "-".into(), |e| e.to_string()));
                        ui.monospace(s.ciphertext.to_string());
                        ui.monospace(s.shared_key.to_string());
                        ui.end_row();
                    }
                });
            });
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                theme::title(ui, icon::PEN_NIB, "Signature algorithms");
                ui.label(
                    RichText::new("HAETAE: sk = seed form, sk(exp) = expanded C/KAT form. AIMer has no key seed: its one format, pt|iv|ct, is the C/KAT form.")
                        .weak(),
                );
                ui.add_space(4.0);
                egui::Grid::new("sigs").striped(true).num_columns(5).spacing([24.0, 4.0]).show(ui, |ui| {
                    for h in ["name", "pk", "sk", "sk(exp)", "sig"] {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for (n, s) in signature_table() {
                        ui.monospace(n);
                        ui.monospace(s.public_key.to_string());
                        ui.monospace(s.secret_key.to_string());
                        ui.monospace(s.expanded_secret_key.map_or_else(|| "-".into(), |e| e.to_string()));
                        ui.monospace(s.signature.to_string());
                        ui.end_row();
                    }
                });
            });
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                theme::title(ui, icon::BOOK_OPEN, "Notes");
                for line in [
                    "KEM: nobody chooses the shared key. Encapsulation derives it from random m and pk; \
                     decapsulation recovers it from ct with sk. Choose Fix m next to Encap to reproduce a run.",
                    "Roles: Both shows everything. Sender encapsulates to a public key it was given. \
                     Receiver generates the key pair, hands out pk, and decapsulates.",
                    "Signature: the message is signed byte for byte (text as UTF-8, files as they are). A context, if used, \
                     must be the same for signing and verifying.",
                    "Signature results: Valid; Not valid (well-formed, but it does not verify); Cannot check (malformed input, \
                     nothing was verified).",
                    "HAETAE signing times vary: it repeats an internal step a random number of times. A large maximum is normal.",
                    "Badges check each value as you type or load it: length for this algorithm, and the PEM-like label.",
                    "Files: names ending in .pem are saved as PEM-like text (KPQC-CALC <alg> <kind>); other names as raw binary. \
                     Both are what the CLI reads with \"@FILE\".",
                    "Timing: the log shows how long each operation took, in ms. The timer button runs it N times and logs \
                     median/min/max. Only release builds give meaningful numbers; this is a quick comparison, not a benchmark.",
                    "The log never shows secret values: only their lengths and whether they match.",
                    "Guide: docs/calc/GUI-guide.md. Formats and the hybrid construction: docs/calc/1-plan.md.",
                ] {
                    ui.label(format!("•  {line}"));
                }
            });
        });
    }

    // ---- Log panel --------------------------------------------------------------------

    fn log_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{}  Log", icon::TERMINAL_WINDOW))
                    .weak()
                    .strong(),
            );
            ui.add_space(12.0);
            ui.label(RichText::new(icon::FUNNEL).weak());
            theme::segmented(
                ui,
                &mut self.log_errors_only,
                &[(false, "All"), (true, "Errors only")],
                190.0,
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let (i, tip) = if self.log_open {
                    (icon::CARET_DOWN, "Hide log")
                } else {
                    (icon::CARET_UP, "Show log")
                };
                if theme::icon_button(ui, i, tip).clicked() {
                    self.log_open = !self.log_open;
                }
                if theme::icon_button(ui, icon::TRASH, "Clear").clicked() {
                    self.s.log.clear();
                    self.s.log.info(log::build_kind());
                }
                if theme::icon_button(ui, icon::FLOPPY_DISK, "Save log…").clicked()
                    && let Some(p) = pick_save("kpqc-gui-log.txt")
                {
                    let r = std::fs::write(&p, self.s.log.text(self.log_errors_only));
                    let name = p.display().to_string();
                    match r {
                        Ok(()) => self
                            .s
                            .log
                            .push("save", &name, "log saved".into(), None, false),
                        Err(e) => self.s.log.push("save", &name, e.to_string(), None, true),
                    }
                }
                if theme::icon_button(ui, icon::COPY, "Copy log").clicked() {
                    ui.ctx().copy_text(self.s.log.text(self.log_errors_only));
                }
            });
        });
        if !self.log_open {
            return;
        }
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().interact_size.y = 18.0;
                        egui::Grid::new("log")
                            .num_columns(6)
                            .spacing([18.0, 3.0])
                            .striped(true)
                            .show(ui, |ui| {
                                for e in self
                                    .s
                                    .log
                                    .entries
                                    .iter()
                                    .filter(|e| !self.log_errors_only || e.error)
                                {
                                    let c = |t: &str| {
                                        let t = RichText::new(t).monospace();
                                        if e.error { t.color(RED) } else { t }
                                    };
                                    ui.label(c(&e.time).weak());
                                    ui.label(c(&e.op).strong());
                                    ui.label(c(&e.subject));
                                    ui.label(c(&e.took.map(log::Took::text).unwrap_or_default()));
                                    match (e.op.as_str(), e.error) {
                                        _ if e.verdict == Some(true) => ui.label(
                                            RichText::new(format!("{} VALID", icon::CHECK_CIRCLE))
                                                .color(theme::GREEN),
                                        ),
                                        _ if e.verdict == Some(false) => ui.label(
                                            RichText::new(format!("{} NOT VALID", icon::X_CIRCLE))
                                                .color(RED),
                                        ),
                                        ("info", _) => ui.label(""),
                                        (_, true) => ui.label(
                                            RichText::new(format!("{} ERROR", icon::X_CIRCLE))
                                                .color(RED),
                                        ),
                                        (_, false) => ui.label(
                                            RichText::new(icon::CHECK_CIRCLE).color(theme::GREEN),
                                        ),
                                    };
                                    ui.label(c(&e.detail));
                                    ui.end_row();
                                }
                            });
                    });
            });
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(theme::soft(Color32::GRAY, 40))
            .inner_margin(Margin::symmetric(12, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(format!("{}  {NOTICE}", icon::INFO));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.weak(RichText::new(log::build_kind()).small());
                    });
                });
            });
        egui::Frame::new()
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}  PQC Calculator", icon::SHIELD_CHECK))
                            .heading()
                            .color(ACCENT),
                    );
                    ui.add_space(16.0);
                    for (t, i, label) in [
                        (Tab::Kem, icon::KEY, "KEM"),
                        (Tab::Hybrid, icon::GIT_MERGE, "Hybrid"),
                        (Tab::Signature, icon::PEN_NIB, "Signature"),
                        (Tab::Vectors, icon::CHECKS, "Vectors and KAT"),
                    ] {
                        let r = tab_button(ui, &mut self.tab, t, i, label);
                        if t == Tab::Vectors {
                            let on = self.spot_on(Spot::VectorsTab);
                            mark(ui, &r, on);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let _ = tab_button(ui, &mut self.tab, Tab::Docs, icon::BOOK_OPEN, "Docs");
                    });
                });
            });
    }

    #[cfg(feature = "shot")]
    fn shot_setup(&mut self, ctx: &egui::Context) {
        let Some(name) = self.shot.as_mut().and_then(|s| s.step(ctx)) else {
            return;
        };
        if self.sig_shot(name) {
            return;
        }
        let s = &mut self.s;
        match name {
            "kem-both" => {
                s.keygen();
                s.encap();
                s.decap();
                s.measure(Action::Encap);
            }
            "kem-sender" => {
                s.role = Role::Sender;
                s.fixed_m = true;
                s.encap();
                s.show_secrets = true;
                let ss = s.ss_enc.get(s.enc).unwrap_or_default();
                s.ss_expected.set(s.enc, "smaug-t-3", &ss);
            }
            "kem-receiver" => {
                s.role = Role::Receiver;
                s.show_secrets = false;
                s.use_seed = true;
                s.pk.set(s.enc, "smaug-t-3", &[0; 10]);
            }
            "hybrid" => {
                self.tab = Tab::Hybrid;
                s.role = Role::Both;
                s.ensure_hybrid();
                s.use_seed = true;
                s.fixed_m = true;
                s.keygen();
                s.encap();
                s.decap();
                s.hy.compare_kdf = true;
            }
            "hybrid-tamper" => {
                s.hy.compare_kdf = false;
                s.flip_ct_byte();
                s.decap();
            }
            "hybrid-eph" => {
                s.encap();
                s.flip_eph_byte();
                s.decap();
            }
            "hybrid-ntru" => {
                s.set_hybrid("ntru-plus-768", Kdf::HkdfSha256);
                s.keygen();
                s.encap();
                s.flip_ct_byte();
                s.decap();
            }
            "kem-ntru" => {
                self.tab = Tab::Kem;
                s.set_alg("ntru-plus-1152");
                s.keygen();
                s.encap();
                s.decap();
            }
            "vectors-kat" => {
                self.tab = Tab::Vectors;
                let (alg, rsp) = (self.kat_alg.clone(), PathBuf::from(&self.kat_rsp));
                s.run_kat(&alg, &rsp, Some(10));
                // Fake a failure to show the diff view.
                if let Some(row) = s.kat.as_mut().and_then(|k| k.rows.get_mut(3)) {
                    if let KatData::Kem(_, got) = &mut row.data {
                        got.ct[412] ^= 1;
                        got.ss[5] ^= 0x40;
                    }
                    row.bad = vec!["ct", "ss"];
                }
                self.kat_open = Some(3);
                self.vk_shown = VkShown::Kat;
            }
            "vectors-check" => {
                self.vk_source = VkSource::Vectors;
                let d = PathBuf::from(&self.vectors_dir);
                s.run_vectors(&d);
                self.vk_shown = VkShown::Vectors;
            }
            "vectors-all" => {
                let d = PathBuf::from(&self.vectors_dir);
                s.run_all(&d, Path::new("."), 10);
                self.vk_shown = VkShown::All;
            }
            "kem-from-kat" => {
                s.open_kat_record(0);
                self.tab = Tab::Kem;
                s.keygen();
                s.encap();
                s.decap();
            }
            "guide-kem" => {
                self.tab = Tab::Kem;
                s.role = Role::Both;
                s.use_seed = false;
                s.fixed_m = false;
                s.set_alg("smaug-t-3");
                self.guide.open = true;
                self.guide.area = Some(crate::guide::Area::Kem);
                self.guide.start(0, s);
                s.keygen();
                s.encap();
            }
            "guide-hybrid" => {
                self.tab = Tab::Hybrid;
                s.ensure_hybrid();
                self.guide.area = Some(crate::guide::Area::Hybrid);
                self.guide.start(2, s);
                s.keygen();
                s.encap();
                s.flip_ct_byte();
            }
            "guide-sig" => {
                self.tab = Tab::Signature;
                s.sig = crate::session::sig::SigState::default();
                s.set_sig_alg("haetae-2");
                self.guide.area = Some(crate::guide::Area::Sig);
                self.guide.start(1, s);
                s.sig_keygen();
                s.sig_sign();
            }
            "guide-sig-done" => {
                s.sig_change_byte();
                s.sig_verify();
                s.sig_restore();
                s.sig_verify();
            }
            "guide-vectors" => {
                self.tab = Tab::Vectors;
                self.vk_source = VkSource::Vectors;
                self.guide.area = Some(crate::guide::Area::Vectors);
                self.guide_tab = Tab::Vectors;
                self.guide.start(1, s);
                s.run_vectors(&PathBuf::from(&self.vectors_dir));
                self.vk_shown = VkShown::Vectors;
            }
            "docs" => self.tab = Tab::Docs,
            "log-hidden" => {
                self.tab = Tab::Kem;
                self.log_open = false;
            }
            _ => {}
        }
    }
}

fn tab_button(ui: &mut egui::Ui, cur: &mut Tab, t: Tab, i: &str, label: &str) -> egui::Response {
    let sel = *cur == t;
    let text = RichText::new(format!("{i}  {label}")).size(15.0);
    let text = if sel {
        text.color(Color32::WHITE).strong()
    } else {
        text
    };
    let b = egui::Button::new(text)
        .fill(if sel { ACCENT } else { Color32::TRANSPARENT })
        .min_size([0.0, 32.0].into());
    let r = ui.add(b);
    if r.clicked() {
        *cur = t;
    }
    r
}

/// A left-aligned table cell of fixed width.
fn cell(ui: &mut egui::Ui, w: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(w, 22.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(w);
            add(ui);
        },
    );
}

impl eframe::App for CalcApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl CalcApp {
    /// Everything in the window.
    fn draw(&mut self, ui: &mut egui::Ui) {
        #[cfg(feature = "shot")]
        self.shot_setup(&ui.ctx().clone());
        self.sig_tick(ui.ctx());
        self.check_tick(ui.ctx());
        egui::Panel::top("top")
            .frame(egui::Frame::new().fill(ui.visuals().panel_fill))
            .show(ui, |ui| self.top_bar(ui));
        // On a low window (a laptop at 150 %) the log starts lower, so that the menus fit.
        // Each case has its own panel id: each remembers the height the user drags it to.
        let low = ui.available_height() < 700.0;
        let (log_id, log_height) = if !self.log_open {
            ("log_hidden", 0.0)
        } else if low {
            ("log_low", 160.0)
        } else {
            ("log", 200.0)
        };
        let log_panel = egui::Panel::bottom(log_id).resizable(self.log_open).frame(
            egui::Frame::new()
                .inner_margin(Margin::symmetric(12, 8))
                .fill(ui.visuals().panel_fill),
        );
        let log_panel = if self.log_open {
            log_panel.default_size(log_height).min_size(90.0)
        } else {
            log_panel
        };
        log_panel.show(ui, |ui| self.log_panel(ui));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(Margin::same(
                        if matches!(
                            self.tab,
                            Tab::Kem | Tab::Hybrid | Tab::Signature | Tab::Vectors
                        ) {
                            0
                        } else {
                            12
                        },
                    ))
                    .fill(ui.visuals().window_fill),
            )
            .show(ui, |ui| match self.tab {
                Tab::Kem => self.kem(ui),
                Tab::Hybrid => self.hybrid(ui),
                Tab::Signature => self.signature(ui),
                Tab::Vectors => self.vectors(ui),
                Tab::Docs => Self::docs(ui),
            });
        self.guide_window(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::sig::{SigRole, SignMode, Target};

    /// Draws a few frames without a window; returns (menu height, room for it).
    fn side_heights(app: &mut CalcApp, ctx: &egui::Context, size: [f32; 2]) -> (f32, f32) {
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, size.into());
        ctx.data_mut(|d| d.remove::<f32>(egui::Id::unique("guide_button")));
        for _ in 0..4 {
            let input = egui::RawInput {
                screen_rect: Some(rect),
                ..Default::default()
            };
            // Nothing is painted: drop the textures (egui checks this in debug builds).
            ctx.run_ui(input, |ui| app.draw(ui)).textures_delta.clear();
        }
        let (h, room): (f32, f32) = ctx.data(|d| d.get_temp(egui::Id::unique("side"))).unwrap();
        // The Guide button under the menus may need scrolling (Jeff, 2026-12-30).
        let guide: f32 = ctx
            .data(|d| d.get_temp(egui::Id::unique("guide_button")))
            .unwrap_or(0.0);
        (h - guide, room)
    }

    /// The window without a window: draws frames and clicks on what is drawn.
    struct Clicker {
        ctx: egui::Context,
        app: CalcApp,
        texts: Vec<(String, egui::Pos2)>,
    }

    impl Clicker {
        fn new() -> Self {
            let ctx = egui::Context::default();
            let app = CalcApp::new(&ctx);
            let mut c = Self {
                ctx,
                app,
                texts: Vec::new(),
            };
            c.frame(Vec::new());
            c.frame(Vec::new());
            c
        }

        fn frame(&mut self, events: Vec<egui::Event>) -> Vec<egui::OutputCommand> {
            fn collect(s: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
                match s {
                    egui::Shape::Text(t) => out.push((
                        t.galley.text().to_string(),
                        t.visual_bounding_rect().center(),
                    )),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
                    _ => {}
                }
            }
            let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 1400.0));
            let input = egui::RawInput {
                screen_rect: Some(rect),
                events,
                focused: true,
                ..Default::default()
            };
            let app = &mut self.app;
            let mut out = self.ctx.run_ui(input, |ui| app.draw(ui));
            out.textures_delta.clear();
            self.texts.clear();
            out.shapes
                .iter()
                .for_each(|s| collect(&s.shape, &mut self.texts));
            out.platform_output.commands
        }

        /// Clicks on the `n`th text that ends with `text`.
        fn click(&mut self, text: &str, n: usize) -> Vec<egui::OutputCommand> {
            let hits: Vec<_> = self
                .texts
                .iter()
                .filter(|(t, _)| t.trim_end().ends_with(text))
                .map(|(_, p)| *p)
                .collect();
            let pos = *hits
                .get(n)
                .unwrap_or_else(|| panic!("no \"{text}\" on screen: {:?}", self.texts));
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            self.frame(vec![egui::Event::PointerMoved(pos)]);
            self.frame(vec![button(true)]);
            let out = self.frame(vec![button(false)]);
            self.frame(Vec::new());
            out
        }

        /// Draws until the action is done; returns the number of frames.
        fn wait(&mut self) -> usize {
            let mut n = 0;
            while self.app.s.sig.work.is_some() || self.app.s.check.is_some() {
                self.frame(Vec::new());
                n += 1;
                std::thread::sleep(Duration::from_millis(1));
            }
            self.frame(Vec::new());
            n
        }

        fn shows(&self, text: &str) -> bool {
            self.texts.iter().any(|(t, _)| t.contains(text))
        }
    }

    /// The Guide window by clicks: it opens, outlines the next button, and follows the
    /// clicks through a path of each tab.
    #[test]
    fn guide_follows_clicks() {
        use crate::guide::Area;
        let mut c = Clicker::new();
        c.click("KeyGen", 0);
        c.click("Guide", 0);
        assert!(c.app.guide.open && c.shows("Guide · KEM"), "{:?}", c.texts);
        assert_eq!(
            c.app.guide.current(),
            Some((Area::Kem, 0, 1)),
            "the KeyGen before does not count"
        );
        assert!(c.app.spot_on(Spot::KeyGen) && !c.app.spot_on(Spot::Encap));
        for b in ["KeyGen", "Encap", "Decap"] {
            c.click(b, 0);
        }
        assert_eq!(c.app.guide.current(), Some((Area::Kem, 0, 5)));
        assert!(c.shows("Done."), "{:?}", c.texts);
        c.click("Tamper with ct", 0);
        for b in ["KeyGen", "Encap", "Flip ct byte", "Decap"] {
            c.click(b, 0);
        }
        assert_eq!(c.app.guide.current(), Some((Area::Kem, 1, 5)));

        c.click("Hybrid", 0);
        assert!(c.shows("Guide · Hybrid"));
        assert_eq!(
            c.app.guide.current(),
            Some((Area::Hybrid, 0, 0)),
            "nothing done in this tab yet"
        );
        for b in ["KeyGen", "Encap", "Decap"] {
            c.click(b, 0);
        }
        assert_eq!(c.app.guide.current(), Some((Area::Hybrid, 0, 4)));

        c.click("Signature", 0);
        c.click("Tamper", 0);
        for b in ["KeyGen", "Sign"] {
            c.click(b, 0);
            c.wait();
        }
        assert!(c.app.spot_on(Spot::FlipByte));
        c.click("Flip byte", 0);
        c.click("Verify", 0);
        c.wait();
        c.click(icon::ARROW_COUNTER_CLOCKWISE, 0);
        c.click("Verify", 0);
        c.wait();
        assert_eq!(c.app.guide.current(), Some((Area::Sig, 1, 7)));
        c.click("Next path  ›", 0);
        assert_eq!(c.app.guide.current(), Some((Area::Sig, 2, 0)));

        // The Vectors and KAT tab has its own paths.
        c.click("Vectors and KAT", 0);
        assert!(c.shows("Guide · Vectors and KAT"), "{:?}", c.texts);
        c.click("2  Test vectors", 0);
        assert!(c.app.spot_on(Spot::Source));
        c.click("Test vectors", 0);
        // Tests run in apps/kpqc-gui; the program, from the repository root.
        c.app.vectors_dir = "../kpqc-cli/testdata".into();
        c.click("Check", 0);
        c.wait();
        assert_eq!(c.app.guide.current(), Some((Area::Vectors, 1, 2)));

        // A KEM path that goes through the Vectors and KAT tab keeps its window there.
        c.click("KEM", 0);
        c.click("5  Check against the KAT", 0);
        assert!(c.app.spot_on(Spot::VectorsTab));
        c.click("Vectors and KAT", 0);
        assert!(c.shows("Guide · KEM"));
        c.click("Official KAT", 0);
        c.app.kat_rsp = format!("../../{}", c.app.kat_rsp);
        assert!(c.app.spot_on(Spot::RunKat));
        c.click("Run KAT", 0);
        c.wait();
        // The window covers the table here (the user drags or folds it): open the row
        // as its link does.
        assert!(c.shows("Open in KEM"));
        c.app.s.open_kat_record(0);
        c.app.tab = Tab::Kem;
        c.frame(Vec::new());
        for b in ["KeyGen", "Encap", "Decap"] {
            c.click(b, 0);
        }
        assert_eq!(c.app.guide.current(), Some((Area::Kem, 4, 6)));
        // Closed, it stops following; the tabs work as before.
        c.click("Guide", 0);
        assert!(!c.app.guide.open && !c.shows("Guide · Signature"));
        assert!(!c.app.spot_on(Spot::KeyGen));
    }

    /// The whole flow with AIMer, by clicks: choose, keys, sign, verify, change a byte,
    /// verify, copy, and paste the 62,720 characters back.
    #[test]
    fn aimer_flow_by_clicks() {
        let mut c = Clicker::new();
        c.click("Signature", 0);
        c.click("haetae-3", 0);
        c.click("aimer-256f", 0);
        assert_eq!(c.app.s.sig.alg, "aimer-256f");
        for b in ["KeyGen", "Sign", "Verify"] {
            // The tab has the text "Signature", so "Sign" is the button only.
            c.click(b, 0);
            c.wait();
        }
        assert!(
            c.shows("Valid signature") && c.shows("31360 B ok") && c.shows("first 256 of 31360 B"),
            "{:?}",
            c.texts
        );
        c.click("Flip byte", 0);
        assert!(c.shows("Not checked"));
        c.click("Verify", 0);
        c.wait();
        assert!(c.shows("Not valid"));
        c.click(icon::ARROW_COUNTER_CLOCKWISE, 0);

        // Copy gives all of it; pasting into the empty field, too.
        let last = c.texts.iter().filter(|(t, _)| t == icon::COPY).count();
        let copied = (0..last).find_map(|i| {
            c.click(icon::COPY, i).into_iter().find_map(|o| match o {
                egui::OutputCommand::CopyText(t) if t.len() > 60_000 => Some(t),
                _ => None,
            })
        });
        let copied = copied.expect("the signature is copied");
        assert_eq!(copied.len(), 62_720);
        c.app.s.sig.signature.clear();
        c.frame(Vec::new());
        // The empty box is under the title: click there and paste.
        let title = c
            .texts
            .iter()
            .rfind(|(t, _)| t.trim_end().ends_with("Signature"))
            .unwrap()
            .1;
        let pos = title + egui::vec2(60.0, 40.0);
        for pressed in [true, false] {
            let button = egui::PointerButton::Primary;
            c.frame(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        let t = std::time::Instant::now();
        c.frame(vec![egui::Event::Paste(copied.clone())]);
        c.frame(Vec::new());
        println!("paste: {:?}", t.elapsed());
        assert_eq!(c.app.s.sig.signature.text.as_str().len(), copied.len());
        c.click("Verify", 0);
        c.wait();
        assert!(c.shows("Valid signature"), "{:?}", c.texts);
    }

    /// A KAT run by clicks: the window keeps drawing, and the button stops it.
    #[test]
    fn kat_by_clicks_keeps_drawing() {
        if !std::path::Path::new("../../baseline/aimer/kat/aimer-256s.txt").is_file() {
            return;
        }
        let mut c = Clicker::new();
        c.click("Vectors and KAT", 0);
        c.app.kat_alg = "aimer-256s".into();
        c.app.kat_rsp = "../../baseline/aimer/kat/aimer-256s.txt".into();
        c.app.kat_all = true;
        c.click("Run KAT", 0);
        assert!(c.shows("Running: ") && c.shows("Stop · "), "{:?}", c.texts);
        for _ in 0..50 {
            c.frame(Vec::new());
        }
        let stop = c
            .texts
            .iter()
            .find(|(t, _)| t.contains("Stop · "))
            .unwrap()
            .0
            .clone();
        let tail = stop[stop.find(" / ").unwrap()..].to_string();
        c.click(&tail, 0);
        assert!(c.wait() > 0);
        assert!(
            c.app.s.kat.as_ref().unwrap().stopped && c.shows("Passed"),
            "{:?}",
            c.texts
        );
    }

    /// A 31,360-byte signature does not slow the window down, short or in full.
    #[test]
    fn long_signatures_draw_fast() {
        let ctx = egui::Context::default();
        let mut app = CalcApp::new(&ctx);
        app.tab = Tab::Signature;
        app.s.set_sig_alg("aimer-256f");
        app.s.sig_keygen();
        app.s.sig_sign();
        app.s.sig_verify();
        for (show_all, enc) in [
            (false, Encoding::Hex),
            (true, Encoding::Hex),
            (true, Encoding::Pem),
        ] {
            app.s.set_encoding(enc);
            app.s.sig.show_all = show_all;
            side_heights(&mut app, &ctx, [1280.0, 645.0]);
            let t = std::time::Instant::now();
            for _ in 0..10 {
                side_heights(&mut app, &ctx, [1280.0, 645.0]);
            }
            let frame = t.elapsed() / 40;
            println!("show all {show_all}, {enc:?}: {frame:?} per frame");
            // Generous: 16 ms is one frame at 60 Hz in a release build.
            assert!(
                cfg!(debug_assertions) || frame < Duration::from_millis(16),
                "{frame:?}"
            );
        }
    }

    /// The left menus fit without scrolling in a maximized window on a 1920x1080 laptop
    /// at 150 % (about 1280x650 points), with the log open. The Guide button under them
    /// is not counted.
    #[test]
    fn menus_fit_on_a_laptop_screen() {
        const LAPTOP: [f32; 2] = [1280.0, 645.0];
        let ctx = egui::Context::default();
        let mut app = CalcApp::new(&ctx);
        let mut over = Vec::new();
        let mut check = |app: &mut CalcApp, what: &str| {
            let (h, room) = side_heights(app, &ctx, LAPTOP);
            println!("{what}: {h:.0} of {room:.0}");
            if h > room {
                over.push(what.to_string());
            }
        };
        check(&mut app, "kem");
        (app.s.use_seed, app.s.fixed_m) = (true, true);
        check(&mut app, "kem, seed and m");
        (app.s.use_seed, app.s.fixed_m) = (false, false);
        app.tab = Tab::Hybrid;
        check(&mut app, "hybrid");
        app.s.use_seed = true;
        check(&mut app, "hybrid, seed");
        app.s.fixed_m = true;
        check(&mut app, "hybrid, seed and m");
        app.tab = Tab::Signature;
        app.s.sig.role = SigRole::Both;
        app.s.sig.target = Target::PublicKey;
        check(&mut app, "signature");
        app.s.sig.use_seed = true;
        app.s.sig.rnd_offered = true;
        app.s.sig.mode = SignMode::Fixed;
        app.s.sig.rnd = "00".repeat(32);
        check(&mut app, "signature, seed and rnd");
        app.tab = Tab::Vectors;
        check(&mut app, "kat");
        app.vk_source = VkSource::Vectors;
        check(&mut app, "vectors");
        assert!(over.is_empty(), "these menus need scrolling: {over:?}");
    }
}
