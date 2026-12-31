//! Drawing code of the Guide window: test paths of the KEM, Hybrid and Signature tabs,
//! with the steps done so far. Content and progress: [`crate::guide`].

use super::{CalcApp, Tab};
use crate::guide::{Area, Spot, View};
use crate::help;
use crate::theme::{self, ACCENT, AMBER, GREEN, icon};
use eframe::egui::{self, Margin, RichText};

/// Width of the path list and of the steps column.
const LIST_WIDTH: f32 = 230.0;
const STEPS_WIDTH: f32 = 380.0;

const fn area_of(tab: Tab) -> Option<Area> {
    match tab {
        Tab::Kem => Some(Area::Kem),
        Tab::Hybrid => Some(Area::Hybrid),
        Tab::Signature => Some(Area::Sig),
        Tab::Vectors => Some(Area::Vectors),
        Tab::Docs => None,
    }
}

/// One row of the path list: number and title, left-aligned; the selected one filled.
fn path_row(ui: &mut egui::Ui, i: usize, title: &str, selected: bool) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(
        egui::vec2(LIST_WIDTH, theme::ROW_HEIGHT + 4.0),
        egui::Sense::click(),
    );
    let fill = if selected {
        theme::soft(ACCENT, 40)
    } else if r.hovered() {
        ui.visuals().widgets.hovered.weak_bg_fill
    } else {
        egui::Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 4.0, fill);
    let color = if selected {
        ACCENT
    } else {
        ui.visuals().text_color()
    };
    let font = egui::TextStyle::Body.resolve(ui.style());
    let pos = rect.left_center() + egui::vec2(8.0, 0.0);
    ui.painter().text(
        pos,
        egui::Align2::LEFT_CENTER,
        format!("{}  {title}", i + 1),
        font,
        color,
    );
    r.on_hover_cursor(egui::CursorIcon::PointingHand)
}

impl CalcApp {
    /// The current step of the Guide window asks for `spot` on this tab.
    pub(super) fn spot_on(&self, spot: Spot) -> bool {
        let Some(area) = self.guide.area else {
            return false;
        };
        let sent = self.guide.spot(area) == Some(Spot::VectorsTab);
        if spot == Spot::VectorsTab {
            return self.tab != Tab::Vectors && sent;
        }
        // A KEM, Hybrid or Signature path that sent the user here: its run button.
        if sent && self.tab == Tab::Vectors {
            let run = if self.vk_source == super::VkSource::Vectors {
                Spot::Check
            } else {
                Spot::RunKat
            };
            return spot == run;
        }
        area_of(self.tab) == Some(area) && self.guide.spot(area) == Some(spot)
    }

    /// The button under the actions that opens and closes the Guide window.
    /// On a low window with the seed inputs open it may sit below the fold (Jeff,
    /// 2026-12-30): the window, once open, has its own close button.
    pub(super) fn guide_button(&mut self, ui: &mut egui::Ui) {
        #[cfg(test)]
        let top = ui.min_rect().bottom();
        ui.add_space(8.0);
        let b = egui::Button::new(format!("{}  Guide", icon::COMPASS)).selected(self.guide.open);
        if ui
            .add_sized([ui.available_width(), theme::ROW_HEIGHT], b)
            .on_hover_text(help::GUIDE)
            .clicked()
        {
            self.guide.open = !self.guide.open;
        }
        #[cfg(test)]
        {
            let h = ui.min_rect().bottom() - top;
            ui.ctx()
                .data_mut(|d| d.insert_temp(egui::Id::unique("guide_button"), h));
        }
    }

    /// The Guide window, over the right part of the window. Follows the tab shown,
    /// except that a path which sends the user to the Vectors and KAT tab (the KAT
    /// paths) stays on when they get there.
    pub(super) fn guide_window(&mut self, ui: &egui::Ui) {
        if self.tab != self.guide_tab || self.guide.area.is_none() {
            let sent = self.tab == Tab::Vectors
                && self
                    .guide
                    .area
                    .is_some_and(|a| self.guide.spot(a) == Some(Spot::VectorsTab));
            if !sent && let Some(a) = area_of(self.tab) {
                self.guide.area = Some(a);
            }
            self.guide_tab = self.tab;
        }
        let view = View {
            s: &self.s,
            vectors: self.vk_source == super::VkSource::Vectors,
            folder: &self.vectors_dir,
        };
        self.guide.update(&view);
        if !self.guide.open || self.tab == Tab::Docs {
            return;
        }
        let Some((area, sel, done)) = self.guide.current() else {
            return;
        };
        let paths = area.paths();
        let mut open = true;
        let mut pick = None;
        let corner =
            ui.max_rect().right_top() + egui::vec2(-(LIST_WIDTH + STEPS_WIDTH + 60.0), 130.0);
        let frame = egui::Frame::window(ui.style()).fill(ui.visuals().panel_fill);
        egui::Window::new(
            RichText::new(format!("{}  Guide · {}", icon::COMPASS, area.title())).strong(),
        )
        .id(egui::Id::unique("guide"))
        .frame(frame)
        .open(&mut open)
        .resizable(false)
        .collapsible(true)
        .default_pos(corner)
        .show(ui.ctx(), |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(LIST_WIDTH);
                    for (i, p) in paths.iter().enumerate() {
                        if path_row(ui, i, p.title, i == sel).clicked() {
                            pick = Some(i);
                        }
                    }
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.set_width(STEPS_WIDTH);
                    self.guide_steps(ui, sel, done, &mut pick);
                });
            });
        });
        self.guide.open = open;
        if let Some(i) = pick {
            self.guide.start(i, &self.s);
            // A path that starts with a result already in place moves on at once.
            let view = View {
                s: &self.s,
                vectors: self.vk_source == super::VkSource::Vectors,
                folder: &self.vectors_dir,
            };
            self.guide.update(&view);
        }
    }

    fn guide_steps(&self, ui: &mut egui::Ui, sel: usize, done: usize, pick: &mut Option<usize>) {
        let Some(area) = self.guide.area else { return };
        let paths = area.paths();
        let path = &paths[sel];
        ui.label(RichText::new(path.about).weak());
        ui.add_space(4.0);
        for (i, st) in path.steps.iter().enumerate() {
            let (sym, color) = if i < done {
                (icon::CHECK_CIRCLE, Some(GREEN))
            } else if i == done {
                (icon::ARROW_RIGHT, Some(AMBER))
            } else {
                (icon::CIRCLE, None)
            };
            let fill = if i == done {
                theme::soft(AMBER, 36)
            } else {
                egui::Color32::TRANSPARENT
            };
            egui::Frame::new()
                .fill(fill)
                .corner_radius(4)
                .inner_margin(Margin::symmetric(6, 3))
                .show(ui, |ui| {
                    ui.set_width(STEPS_WIDTH - 12.0);
                    ui.horizontal_top(|ui| {
                        let s = RichText::new(sym);
                        ui.label(color.map_or_else(|| s.clone().weak(), |c| s.clone().color(c)));
                        let t = RichText::new(st.text);
                        ui.add(egui::Label::new(if i > done { t.weak() } else { t }).wrap());
                    });
                });
        }
        let n = path.steps.len();
        ui.add_space(6.0);
        if done >= n {
            ui.label(
                RichText::new(format!("{}  Done. {}", icon::CHECK_CIRCLE, path.note)).color(GREEN),
            );
        } else {
            ui.add(egui::Label::new(RichText::new(path.note).small().weak()).wrap());
        }
        if let Some(cli) = path.cli {
            let cmd = cli(&self.s);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .button(icon::COPY)
                    .on_hover_text(help::GUIDE_COPY)
                    .clicked()
                {
                    ui.ctx().copy_text(cmd.clone());
                }
                ui.add(egui::Label::new(RichText::new(&cmd).monospace().small()).wrap());
            });
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{} / {n} done", done.min(n))).weak());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if sel + 1 < paths.len() && ui.button("Next path  ›").clicked() {
                    *pick = Some(sel + 1);
                }
                if ui
                    .button(format!("{}  Start over", icon::ARROW_COUNTER_CLOCKWISE))
                    .clicked()
                {
                    *pick = Some(sel);
                }
            });
        });
    }
}
