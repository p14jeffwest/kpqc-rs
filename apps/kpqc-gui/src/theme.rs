//! Look and feel: fonts (with Phosphor icons), sizes, colours, and small widgets
//! used across the tabs.

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Margin, RichText, Stroke, TextStyle, Vec2,
};
pub use egui_phosphor::regular as icon;

/// Accent (actions, selection).
pub const ACCENT: Color32 = Color32::from_rgb(37, 99, 235);
/// Success.
pub const GREEN: Color32 = Color32::from_rgb(22, 140, 72);
/// Failure.
pub const RED: Color32 = Color32::from_rgb(206, 44, 44);
/// Warning.
pub const AMBER: Color32 = Color32::from_rgb(180, 100, 0);

/// `c` at `alpha` (0-255), for soft backgrounds.
#[must_use]
pub fn soft(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

/// Adds the Korean font of Windows as the last fallback, so that a Korean message is
/// readable. Read from the system, not shipped with the program; without it, Korean
/// shows as boxes and everything else works.
fn add_korean(fonts: &mut egui::FontDefinitions) {
    let Some(windows) = std::env::var_os("WINDIR") else {
        return;
    };
    let Ok(bytes) = std::fs::read(
        std::path::Path::new(&windows)
            .join("Fonts")
            .join("malgun.ttf"),
    ) else {
        return;
    };
    fonts.font_data.insert(
        "korean".into(),
        std::sync::Arc::new(egui::FontData::from_owned(bytes)),
    );
    for family in fonts.families.values_mut() {
        family.push("korean".into());
    }
}

/// Installs fonts and style (both light and dark themes).
pub fn setup(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    add_korean(&mut fonts);
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|st| {
        st.text_styles = [
            (TextStyle::Heading, FontId::proportional(20.0)),
            (TextStyle::Body, FontId::proportional(14.5)),
            (TextStyle::Button, FontId::proportional(14.5)),
            (TextStyle::Monospace, FontId::monospace(13.5)),
            (TextStyle::Small, FontId::proportional(12.0)),
        ]
        .into();
        st.spacing.item_spacing = Vec2::new(8.0, 7.0);
        st.spacing.button_padding = Vec2::new(10.0, 5.0);
        st.spacing.interact_size.y = 28.0;
        let v = &mut st.visuals;
        v.selection.bg_fill = ACCENT;
        v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
        v.hyperlink_color = ACCENT;
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(6);
        }
        v.widgets.noninteractive.corner_radius = CornerRadius::same(6);
    });
}

/// A filled accent button with an icon, `width` wide.
pub fn primary(ui: &mut egui::Ui, icon: &str, text: &str, width: f32) -> egui::Response {
    let t = RichText::new(format!("{icon}  {text}"))
        .color(Color32::WHITE)
        .strong();
    ui.add_sized([width, 32.0], egui::Button::new(t).fill(ACCENT))
}

/// A plain button with an icon, `width` wide.
pub fn secondary(ui: &mut egui::Ui, icon: &str, text: &str, width: f32) -> egui::Response {
    ui.add_sized([width, 32.0], egui::Button::new(format!("{icon}  {text}")))
}

/// The main button of a row in the left panel.
pub fn row_primary(ui: &mut egui::Ui, icon: &str, text: &str) -> egui::Response {
    let t = RichText::new(format!("{icon}  {text}"))
        .color(Color32::WHITE)
        .strong();
    ui.add_sized([MAIN_WIDTH, ROW_HEIGHT], egui::Button::new(t).fill(ACCENT))
}

/// Another button of a row in the left panel, `width` wide.
pub fn row_button(ui: &mut egui::Ui, text: &str, width: f32) -> egui::Response {
    ui.spacing_mut().button_padding.x = 4.0;
    ui.add_sized([width, ROW_HEIGHT], egui::Button::new(text))
}

/// A square icon-only button with a tooltip.
pub fn icon_button(ui: &mut egui::Ui, icon: &str, tip: &str) -> egui::Response {
    // 28 points, or the row height where rows are tighter.
    let h = ui.spacing().interact_size.y.min(28.0);
    ui.add_sized([28.0, h], egui::Button::new(RichText::new(icon).size(16.0)))
        .on_hover_text(tip)
}

/// A segmented choice (equal-width cells over `width`).
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    value: &mut T,
    options: &[(T, &str)],
    width: f32,
) {
    let o: Vec<(T, &str, &str)> = options.iter().map(|&(v, l)| (v, l, "")).collect();
    segmented_tips(ui, value, &o, width);
}

/// [`segmented`] with a hover text per option (empty: none).
pub fn segmented_tips<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    value: &mut T,
    options: &[(T, &str, &str)],
    width: f32,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        #[allow(clippy::cast_precision_loss)]
        let w = (width - 2.0 * (options.len() as f32 - 1.0)) / options.len() as f32;
        // Smaller text where the cells are narrow (left panel).
        let (size, pad) = if w < 40.0 {
            (12.0, 1.0)
        } else if w < 80.0 {
            (13.0, 4.0)
        } else {
            (14.5, 4.0)
        };
        ui.spacing_mut().button_padding.x = pad;
        for &(v, label, tip) in options {
            let sel = *value == v;
            let text = RichText::new(label).size(size);
            let text = if sel {
                text.color(Color32::WHITE)
            } else {
                text
            };
            let b = egui::Button::new(text).fill(if sel {
                ACCENT
            } else {
                ui.visuals().widgets.inactive.weak_bg_fill
            });
            let mut r = ui.add_sized([w, 26.0], b);
            if !tip.is_empty() {
                r = r.on_hover_text(tip);
            }
            if r.clicked() {
                *value = v;
            }
        }
    });
}

/// A card: rounded frame with a soft fill.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A section title: `1  SETUP` in the accent colour.
pub fn section(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).small().strong().color(ACCENT));
}

/// Longest open list before it scrolls: room for every algorithm of a list.
pub const LIST_HEIGHT: f32 = 480.0;
/// Height of a row in the left panel.
pub const ROW_HEIGHT: f32 = 26.0;
/// Widths in the rows of the left panel: a row name, the main button, the timer button.
pub const NAME_WIDTH: f32 = 64.0;
pub const MAIN_WIDTH: f32 = 104.0;
pub const TIMER_WIDTH: f32 = 36.0;

/// A card of the left panel: tighter than [`card`], one row per control.
pub fn side_card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
            ui.spacing_mut().interact_size.y = ROW_HEIGHT;
            ui.spacing_mut().button_padding.y = 3.0;
            add(ui)
        })
        .inner
}

/// `name  [control]` on one row; `add` gets the width that is left.
pub fn named_row<R>(ui: &mut egui::Ui, name: &str, add: impl FnOnce(&mut egui::Ui, f32) -> R) -> R {
    ui.horizontal(|ui| {
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(NAME_WIDTH, ROW_HEIGHT), egui::Sense::hover());
        let font = TextStyle::Body.resolve(ui.style());
        ui.painter().text(
            rect.left_center(),
            egui::Align2::LEFT_CENTER,
            name,
            font,
            ui.visuals().text_color(),
        );
        let w = ui.available_width();
        add(ui, w)
    })
    .inner
}

/// The `2   ACTIONS` title, with the number of runs of the timer buttons on the right.
pub fn actions_title(ui: &mut egui::Ui, repeat: &mut usize) {
    ui.horizontal(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        ui.spacing_mut().button_padding.y = 1.0;
        section(ui, "2   ACTIONS");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(egui::DragValue::new(repeat).range(1..=10_000).prefix("×"))
                .on_hover_text(crate::help::RUNS);
            ui.label(
                RichText::new(format!("{} runs", icon::TIMER))
                    .small()
                    .weak(),
            )
            .on_hover_text(crate::help::RUNS);
        });
    });
}

/// A card title with an icon.
pub fn title(ui: &mut egui::Ui, icon: &str, text: &str) {
    ui.label(RichText::new(format!("{icon}  {text}")).strong());
}

/// A small coloured badge with an icon.
pub fn badge(ui: &mut egui::Ui, ok: bool, text: &str) {
    let (c, i) = if ok {
        (GREEN, icon::CHECK_CIRCLE)
    } else {
        (RED, icon::WARNING_CIRCLE)
    };
    egui::Frame::new()
        .fill(soft(c, 28))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(format!("{i} {text}")).small().color(c));
        });
}
