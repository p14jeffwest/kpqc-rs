//! Drawing code of the Signature tab. State and operations: [`crate::session::sig`];
//! design: `docs/calc/signature-ux.md`.

use super::{
    CalcApp, FieldClicks, VALUE_HEIGHT, check_badge, field_buttons, hex_input, mark, pick_open,
    pick_save, side_panel,
};
use crate::guide::Spot;
use crate::help;
use crate::session::sig::{
    ByteInput, LONG_VALUE, MsgSource, SigAction, SigField, SigRole, SignMode, Target, Verdict,
};
use crate::session::{Check, DEFAULT_SEED};
use crate::theme::{self, AMBER, GREEN, RED, icon};
use calc_core::SIGNATURES;
use eframe::egui::{self, CornerRadius, Margin, RichText};
use std::time::Duration;

const fn action_icon(a: SigAction) -> &'static str {
    match a {
        SigAction::Keygen => icon::KEY,
        SigAction::Sign => icon::PEN_NIB,
        SigAction::Verify => icon::SEAL_CHECK,
    }
}

const fn field_icon(w: SigField) -> &'static str {
    match w {
        SigField::Pk => icon::KEY,
        SigField::Sk => icon::LOCK_KEY,
        SigField::Sig => icon::PEN_NIB,
    }
}

fn weak(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(RichText::new(text).small().weak());
}

/// A text box for [`ByteInput`].
fn byte_input(ui: &mut egui::Ui, input: &mut ByteInput, rows: usize, hint: &str) {
    ui.add(
        egui::TextEdit::multiline(&mut input.text)
            .font(egui::TextStyle::Monospace)
            .hint_text(if input.hex { "hex" } else { hint })
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    );
}

impl CalcApp {
    fn sig_setup_card(&mut self, ui: &mut egui::Ui) {
        theme::side_card(ui, |ui| {
            theme::section(ui, "1   SETUP");
            let mut alg = self.s.sig.alg.clone();
            let on = self.spot_on(Spot::Algorithm);
            theme::named_row(ui, "Algorithm", |ui, w| {
                let r = egui::ComboBox::from_id_salt("sigalg")
                    .selected_text(&alg)
                    .width(w)
                    .height(theme::LIST_HEIGHT)
                    .show_ui(ui, |ui| {
                        for n in SIGNATURES {
                            ui.selectable_value(&mut alg, (*n).to_string(), *n);
                        }
                    })
                    .response
                    .on_hover_text(help::SIG_ALGORITHM);
                mark(ui, &r, on);
            });
            self.s.set_sig_alg(&alg);
            if let Some(z) = self.s.sig.sizes() {
                let exp = z
                    .expanded_secret_key
                    .map_or_else(String::new, |e| format!("/{e}"));
                weak(
                    ui,
                    format!(
                        "pk {} · sk {}{exp} · sig {} B",
                        z.public_key, z.secret_key, z.signature
                    ),
                );
            }
            let roles = [
                (SigRole::Both, "Both", help::SIG_ROLE_BOTH),
                (SigRole::Signer, "Signer", help::SIG_ROLE_SIGNER),
                (SigRole::Verifier, "Verifier", help::SIG_ROLE_VERIFIER),
            ];
            let on = self.spot_on(Spot::Role);
            theme::named_row(ui, "Role", |ui, w| {
                let r = ui
                    .scope(|ui| theme::segmented_tips(ui, &mut self.s.sig.role, &roles, w))
                    .response;
                mark(ui, &r, on);
            });
        });
    }

    /// The button that times an action; while it runs, the progress (click: stop).
    fn sig_measure_button(&mut self, ui: &mut egui::Ui, a: SigAction) {
        if self.s.sig.work.as_ref().is_some_and(|w| w.action == a) {
            ui.add_sized(
                [theme::TIMER_WIDTH, theme::ROW_HEIGHT],
                egui::Spinner::new().size(16.0),
            );
            return;
        }
        match &self.s.sig.job {
            Some(j) if j.action == a => {
                let text = format!("{}%", j.progress() * 100 / j.total);
                if theme::row_button(ui, &text, theme::TIMER_WIDTH)
                    .on_hover_text(help::STOP)
                    .clicked()
                {
                    j.stop();
                }
            }
            job => {
                let idle = job.is_none();
                let r = ui
                    .add_enabled_ui(idle, |ui| {
                        theme::row_button(ui, icon::TIMER, theme::TIMER_WIDTH)
                    })
                    .inner;
                mark(ui, &r, a == SigAction::Sign && self.spot_on(Spot::TimeSign));
                let tip = if a == SigAction::Sign {
                    help::MEASURE_SIGN
                } else {
                    help::MEASURE
                };
                if r.on_hover_text(tip).clicked() {
                    self.s.sig_measure(a);
                }
            }
        }
    }

    /// One action per row, as in the KEM tab.
    fn sig_action_row(&mut self, ui: &mut egui::Ui, a: SigAction) {
        let tip = match a {
            SigAction::Keygen => help::SIG_KEYGEN,
            SigAction::Sign => help::SIGN,
            SigAction::Verify => help::VERIFY,
        };
        let button = match a {
            SigAction::Keygen => Spot::KeyGen,
            SigAction::Sign => Spot::Sign,
            SigAction::Verify => Spot::Verify,
        };
        let (on, on_mode) = (
            self.spot_on(button),
            a == SigAction::Sign && self.spot_on(Spot::SignMode),
        );
        ui.horizontal(|ui| {
            let r = theme::row_primary(ui, action_icon(a), a.label()).on_hover_text(tip);
            mark(ui, &r, on);
            if r.clicked() {
                self.s.sig_start(a);
            }
            let w = ui.available_width() - theme::TIMER_WIDTH - ui.spacing().item_spacing.x;
            let s = &mut self.s.sig;
            match a {
                SigAction::Keygen => {
                    let o = [(false, "Rand", help::RANDOM), (true, "Seed", help::SEED)];
                    theme::segmented_tips(ui, &mut s.use_seed, &o, w);
                }
                SigAction::Sign => {
                    let o = [
                        (SignMode::Random, "Rand", help::SIGN_RANDOM),
                        (SignMode::Deterministic, "Det", help::SIGN_DETERMINISTIC),
                        (SignMode::Fixed, "KAT", help::SIGN_FIXED),
                    ];
                    let n = if s.rnd_offered { 3 } else { 2 };
                    let r = ui
                        .scope(|ui| theme::segmented_tips(ui, &mut s.mode, &o[..n], w))
                        .response;
                    mark(ui, &r, on_mode);
                }
                SigAction::Verify => {
                    ui.allocate_space(egui::vec2(w, 0.0));
                }
            }
            self.sig_measure_button(ui, a);
        });
        let s = &mut self.s.sig;
        if a == SigAction::Keygen && s.use_seed {
            let c = s.check_seed();
            if hex_input(ui, &mut s.seed, "CTR_DRBG seed, 48 B hex", &c, true) {
                s.seed = DEFAULT_SEED.into();
            }
        }
        if a == SigAction::Sign && s.mode == SignMode::Fixed {
            let c = s.check_rnd();
            hex_input(
                ui,
                &mut s.rnd,
                "random bytes of the KAT record, hex",
                &c,
                false,
            );
        }
    }

    /// Change one byte of a value and put it back: `[value] [Flip byte] [restore]`.
    fn sig_change_row(&mut self, ui: &mut egui::Ui) {
        let on = [
            self.spot_on(Spot::FlipTarget),
            self.spot_on(Spot::FlipByte),
            self.spot_on(Spot::Restore),
        ];
        ui.horizontal(|ui| {
            let s = &mut self.s.sig;
            let r = egui::ComboBox::from_id_salt("sigtarget")
                .selected_text(s.target.label())
                .width(theme::MAIN_WIDTH)
                .show_ui(ui, |ui| {
                    for t in [
                        Target::Signature,
                        Target::Message,
                        Target::Context,
                        Target::PublicKey,
                    ] {
                        ui.selectable_value(&mut s.target, t, t.label());
                    }
                })
                .response
                .on_hover_text(help::CHANGE_TARGET);
            mark(ui, &r, on[0]);
            let (changed, can_restore) = (s.is_changed(s.target), s.can_restore());
            let w = ui.available_width() - theme::TIMER_WIDTH - ui.spacing().item_spacing.x;
            let flip = format!("{}  Flip byte", icon::FLASK);
            let r = ui
                .add_enabled_ui(!changed, |ui| theme::row_button(ui, &flip, w))
                .inner;
            mark(ui, &r, on[1]);
            if r.on_hover_text(help::CHANGE_BYTE)
                .on_disabled_hover_text(help::CHANGED_ALREADY)
                .clicked()
            {
                self.s.sig_change_byte();
            }
            let undo = icon::ARROW_COUNTER_CLOCKWISE;
            let r = ui
                .add_enabled_ui(can_restore, |ui| {
                    theme::row_button(ui, undo, theme::TIMER_WIDTH)
                })
                .inner;
            mark(ui, &r, on[2]);
            if r.on_hover_text(help::RESTORE)
                .on_disabled_hover_text(help::RESTORE)
                .clicked()
            {
                self.s.sig_restore();
            }
        });
    }

    fn sig_side(&mut self, ui: &mut egui::Ui) {
        self.sig_setup_card(ui);
        theme::actions_title(ui, &mut self.s.repeat);
        theme::side_card(ui, |ui| {
            for &a in self.s.sig.role.actions() {
                self.sig_action_row(ui, a);
            }
            if self.s.sig.role.verifies() {
                self.sig_change_row(ui);
            }
        });
        self.guide_button(ui);
    }

    fn verdict_strip(&self, ui: &mut egui::Ui) {
        let neutral = ui.visuals().weak_text_color();
        let (color, i, head, text) = match self.s.sig.verdict() {
            Verdict::NotChecked => (
                neutral,
                icon::MINUS_CIRCLE,
                "Not checked",
                "Verify gives the result here.",
            ),
            Verdict::Valid(t) => (GREEN, icon::CHECK_CIRCLE, "Valid signature", t.as_str()),
            Verdict::NotValid(t) => (RED, icon::X_CIRCLE, "Not valid", t.as_str()),
            Verdict::CannotCheck(t) => (AMBER, icon::WARNING, "Cannot check", t.as_str()),
        };
        egui::Frame::new()
            .fill(theme::soft(color, 28))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("{i}  {head}"))
                            .size(16.0)
                            .strong()
                            .color(color),
                    );
                    ui.label(text);
                });
            })
            .response
            .on_hover_text(help::VERDICT);
        ui.add_space(6.0);
    }

    fn message_card(&mut self, ui: &mut egui::Ui) {
        let mut open_file = false;
        theme::card(ui, |ui| {
            let mut source = self.s.sig.msg.source();
            ui.horizontal(|ui| {
                theme::title(ui, icon::FILE_TEXT, "Message");
                theme::segmented_tips(
                    ui,
                    &mut source,
                    &[
                        (MsgSource::Text, "Text", help::MSG_TEXT),
                        (MsgSource::Hex, "Hex", help::MSG_HEX),
                        (MsgSource::File, "File", help::MSG_FILE),
                    ],
                    210.0,
                );
                match self.s.sig.msg.bytes() {
                    Ok(b) => weak(ui, format!("{} B", b.len())),
                    Err(e) => check_badge(ui, &Check::Bad(e)),
                }
            });
            if source != self.s.sig.msg.source() {
                self.s.set_msg_source(source);
                open_file = source == MsgSource::File && self.s.sig.msg.file.is_none();
            }
            let m = &mut self.s.sig.msg;
            if m.from_file {
                ui.horizontal(|ui| {
                    open_file |= ui
                        .button(format!("{}  Choose file…", icon::FOLDER_OPEN))
                        .clicked();
                    if let Some(f) = &m.file {
                        ui.label(RichText::new(&f.name).strong());
                        weak(ui, format!("{} B · SHA-256 {}…", f.bytes.len(), f.sha256));
                    }
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("msg")
                    .max_height(VALUE_HEIGHT)
                    .show(ui, |ui| {
                        byte_input(ui, &mut m.input, 2, "the message to sign (may be empty)");
                    });
            }
            self.context_row(ui);
        });
        if open_file && let Some(p) = pick_open() {
            self.s.load_msg(&p);
        }
        ui.add_space(6.0);
    }

    /// The context: one line, folded unless it is used.
    fn context_row(&mut self, ui: &mut egui::Ui) {
        let used = !self.s.sig.ctx.text.is_empty();
        let open = self.sig_ctx_open || used;
        let check = self.s.sig.check_ctx();
        ui.horizontal(|ui| {
            let caret = if open {
                icon::CARET_DOWN
            } else {
                icon::CARET_RIGHT
            };
            let text = if used { "Context" } else { "Context: none" };
            let b =
                egui::Button::new(RichText::new(format!("{caret}  {text}")).small()).frame(false);
            if ui.add(b).on_hover_text(help::CONTEXT).clicked() {
                self.sig_ctx_open = !open;
            }
            if open {
                let mut hex = self.s.sig.ctx.hex;
                let options = [
                    (false, "Text", help::CTX_TEXT),
                    (true, "Hex", help::CTX_HEX),
                ];
                theme::segmented_tips(ui, &mut hex, &options, 120.0);
                if hex != self.s.sig.ctx.hex {
                    self.s.set_ctx_hex(hex);
                }
                check_badge(ui, &check);
            }
        });
        if open {
            byte_input(
                ui,
                &mut self.s.sig.ctx,
                1,
                "optional, up to 255 bytes; the verifier needs the same one",
            );
        }
    }

    fn sig_value_card(&mut self, ui: &mut egui::Ui, w: SigField) {
        let check = self.s.sig_check(w);
        let (enc, show) = (self.s.enc, self.s.show_secrets);
        let mut clicks = FieldClicks::default();
        theme::card(ui, |ui| {
            let short = self.s.sig.shortened(w, enc);
            let masked = self.s.sig.field(w).masked(show);
            ui.horizontal(|ui| {
                theme::title(ui, field_icon(w), w.title());
                check_badge(ui, &check);
                if w == SigField::Sig {
                    match self.s.sig.expected_match(enc) {
                        Some(true) => theme::badge(ui, true, "= KAT file"),
                        Some(false) => theme::badge(ui, false, "≠ KAT file"),
                        None => {}
                    }
                }
                clicks = field_buttons(ui, true, masked, self.s.sig.field(w).text.as_str());
            });
            if let (Some((n, first)), false) = (&short, masked) {
                ui.add(egui::Label::new(RichText::new(format!("{first}…")).monospace()).wrap());
                ui.horizontal(|ui| {
                    weak(ui, format!("first {} of {n} B, in hex", first.len() / 2));
                    if ui.small_button("Show all").clicked() {
                        self.s.sig.show_all = true;
                    }
                });
                return;
            }
            // Text longer than this in any encoding holds a long value.
            let long = w == SigField::Sig
                && self.s.sig.show_all
                && self.s.sig.signature.text.as_str().len() > 2 * LONG_VALUE;
            if long && ui.small_button("Show less").clicked() {
                self.s.sig.show_all = false;
            }
            let f = self.s.sig.field_mut(w);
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
        if clicks.copy {
            self.s.sig_copied(w);
        }
        if clicks.load
            && let Some(p) = pick_open()
        {
            self.s.sig_load(w, &p);
        }
        if clicks.save
            && let Some(p) = pick_save(&format!("{}.pem", w.file_stem()))
        {
            self.s.sig_save(w, &p);
        }
        ui.add_space(6.0);
    }

    pub(super) fn signature(&mut self, ui: &mut egui::Ui) {
        // An action that is still running has read its inputs: no edits until it ends.
        let idle = self.s.sig.work.is_none();
        side_panel(ui, "sig_side", |ui| {
            ui.add_enabled_ui(idle, |ui| self.sig_side(ui));
        });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(Margin::same(12))
                    .fill(ui.visuals().window_fill),
            )
            .show(ui, |ui| {
                if !idle {
                    ui.disable();
                }
                self.view_bar(ui);
                ui.add_space(6.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.s.sig.role.verifies() {
                        self.verdict_strip(ui);
                    }
                    self.message_card(ui);
                    for &w in self.s.sig.role.fields() {
                        self.sig_value_card(ui, w);
                    }
                });
            });
    }

    /// Once per frame, on every tab: a measurement may end while another tab is open.
    pub(super) fn sig_tick(&mut self, ctx: &egui::Context) {
        self.s.sig_tick();
        if self.s.sig.work.is_some() {
            ctx.request_repaint_after(Duration::from_millis(20));
        } else if self.s.sig.job.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// Screens of the `shot` feature. Returns false if `name` is not one of them.
    #[cfg(feature = "shot")]
    pub(super) fn sig_shot(&mut self, name: &str) -> bool {
        let s = &mut self.s;
        match name {
            "sig-empty" => {
                self.tab = super::Tab::Signature;
                self.log_open = true;
                s.set_encoding(calc_core::codec::Encoding::Hex);
            }
            "sig-valid" => {
                s.sig.msg.input.text = "Hello, 안녕하세요".into();
                s.sig_keygen();
                s.sig_sign();
                s.sig_verify();
            }
            "sig-not-valid" => {
                s.sig.target = Target::Message;
                s.sig_change_byte();
                s.sig_verify();
            }
            "sig-cannot-check" => {
                s.sig_restore();
                s.sig.signature.set(s.enc, "haetae-3", &[7; 2348]);
                s.sig_verify();
            }
            "sig-signer" => {
                s.sig.role = SigRole::Signer;
                s.show_secrets = true;
                s.sig.ctx.text = "context".into();
                s.sig_sign();
                s.repeat = 10_000;
                s.sig_measure(SigAction::Sign);
            }
            "sig-verifier" => {
                if let Some(j) = &s.sig.job {
                    j.stop();
                }
                s.repeat = 100;
                s.sig.role = SigRole::Verifier;
                s.show_secrets = false;
                s.load_msg(std::path::Path::new("README.md"));
                s.sig.signature.set(s.enc, "haetae-3", &[0x5a; 31_360]);
            }
            "sig-from-kat" => {
                s.run_kat(
                    "haetae-2",
                    std::path::Path::new("baseline/haetae/kat/PQCsignKAT_haetae_mode2.rsp"),
                    Some(10),
                );
                s.open_sig_kat_record(0);
                s.sig_sign();
                s.sig_verify();
            }
            "sig-kat" => {
                self.tab = super::Tab::Vectors;
                self.vk_source = super::VkSource::Kat;
                self.kat_alg = "haetae-2".into();
                self.kat_rsp = "baseline/haetae/kat/PQCsignKAT_haetae_mode2.rsp".into();
                if let Some(row) = s.kat.as_mut().and_then(|k| k.rows.get_mut(1)) {
                    if let crate::session::KatData::Sig(_, got) = &mut row.data {
                        got.sig[700] ^= 1;
                    }
                    row.bad = vec!["sig", "verify"];
                }
                self.kat_open = Some(1);
                self.vk_shown = super::VkShown::Kat;
            }
            "aimer-valid" | "aimer-show-all" => {
                self.tab = super::Tab::Signature;
                s.sig = crate::session::sig::SigState::default();
                s.set_sig_alg("aimer-256f");
                s.sig.show_all = name == "aimer-show-all";
                s.sig_keygen();
                s.sig_sign();
                s.sig_verify();
            }
            "aimer-kat" | "aimer-running" => {
                self.tab = super::Tab::Vectors;
                self.vk_shown = super::VkShown::Kat;
                self.kat_alg = "aimer-256s".into();
                self.kat_rsp = "baseline/aimer/kat/aimer-256s.txt".into();
                self.kat_open = Some(1);
                if name == "aimer-running" {
                    s.kat = None;
                    let task = crate::session::checks::CheckTask::Kat {
                        alg: self.kat_alg.clone(),
                        file: (&self.kat_rsp).into(),
                        limit: None,
                    };
                    s.check_start(task);
                    return true;
                }
                s.run_kat("aimer-256s", std::path::Path::new(&self.kat_rsp), Some(5));
                if let Some(row) = s.kat.as_mut().and_then(|k| k.rows.get_mut(1)) {
                    if let crate::session::KatData::Sig(_, got) = &mut row.data {
                        got.sig_sha256[3] ^= 1;
                    }
                    row.bad = vec!["sig"];
                }
            }
            "aimer-from-kat" => {
                s.open_sig_kat_record(0);
                self.tab = super::Tab::Signature;
                s.sig_sign();
                s.sig_verify();
            }
            _ => return false,
        }
        true
    }
}
