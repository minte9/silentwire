//! The egui application: connection table and status line.

use std::time::{Duration, Instant};

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use silentwire_core::Collector;

use crate::frame_stats::FrameStats;
use crate::view::{self, Cell, Row, Status};
use crate::worker::Worker;

/// Fixed refresh interval (D7).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// Without new data the UI wakes up this often to detect a stalled collector.
const WATCHDOG: Duration = Duration::from_secs(5);

/// A snapshot older than this is reported as stale.
const STALE_AFTER: Duration = Duration::from_secs(6);

const ROW_HEIGHT: f32 = 20.0;

/// Rows and status for the snapshot currently shown, rebuilt only when a new
/// snapshot arrives.
struct Shown {
    sequence: u64,
    applied_at: Instant,
    rows: Vec<Row>,
    status: Status,
}

pub struct SilentWireApp {
    worker: Result<Worker, String>,
    shown: Option<Shown>,
    frame_stats: Option<FrameStats>,
}

impl SilentWireApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = cc.egui_ctx.clone();
        let worker = Worker::start(Collector::new(), REFRESH_INTERVAL, move || {
            ctx.request_repaint()
        })
        .map_err(|e| format!("could not start monitoring: {e}"));
        SilentWireApp {
            worker,
            shown: None,
            frame_stats: FrameStats::from_env(),
        }
    }

    /// Picks up a newer snapshot from the worker, if any.
    fn refresh(&mut self) {
        let Ok(worker) = &self.worker else { return };
        let Some(latest) = worker.latest() else {
            return;
        };
        if self
            .shown
            .as_ref()
            .is_some_and(|s| s.sequence == latest.sequence)
        {
            return;
        }
        self.shown = Some(Shown {
            sequence: latest.sequence,
            applied_at: Instant::now(),
            rows: view::rows(&latest.snapshot),
            status: view::status(&latest.snapshot),
        });
        if let Some(stats) = &mut self.frame_stats
            && stats.refresh_applied()
        {
            eprintln!("{}", stats.summary());
        }
    }

    /// Problems with monitoring itself, shown above the regular warnings.
    fn monitoring_problem(&self) -> Option<String> {
        match &self.worker {
            Err(message) => Some(format!("Error: {message}")),
            Ok(worker) if !worker.is_running() => Some(
                "Error: monitoring stopped unexpectedly. The list below is no longer updated."
                    .to_string(),
            ),
            Ok(_) => match &self.shown {
                Some(shown) if shown.applied_at.elapsed() > STALE_AFTER => Some(format!(
                    "Warning: no update for {} seconds.",
                    shown.applied_at.elapsed().as_secs()
                )),
                _ => None,
            },
        }
    }
}

fn warning_text(ui: &egui::Ui, text: &str) -> egui::RichText {
    egui::RichText::new(text).color(ui.visuals().warn_fg_color)
}

fn cell(ui: &mut egui::Ui, cell: &Cell) {
    let response = ui.add(egui::Label::new(cell.text.as_str()).truncate());
    if let Some(hint) = cell.hint {
        response.on_hover_text(hint);
    }
}

fn table(ui: &mut egui::Ui, rows: &[Row]) {
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(70.0))
        .column(Column::exact(95.0))
        .column(Column::initial(230.0).at_least(80.0).clip(true))
        .column(Column::initial(230.0).at_least(80.0).clip(true))
        .column(Column::initial(200.0).at_least(60.0).clip(true))
        .column(Column::remainder().at_least(80.0).clip(true))
        .header(ROW_HEIGHT + 4.0, |mut header| {
            for title in [
                "PROTOCOL",
                "STATE",
                "LOCAL ADDRESS",
                "REMOTE ADDRESS",
                "USER",
                "PROCESS",
            ] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut table_row| {
                let Some(row) = rows.get(table_row.index()) else {
                    return;
                };
                table_row.col(|ui| {
                    ui.label(row.protocol);
                });
                table_row.col(|ui| {
                    ui.label(row.state.as_str());
                });
                table_row.col(|ui| {
                    ui.add(egui::Label::new(row.local.as_str()).truncate());
                });
                table_row.col(|ui| {
                    ui.add(egui::Label::new(row.remote.as_str()).truncate());
                });
                table_row.col(|ui| cell(ui, &row.user));
                table_row.col(|ui| cell(ui, &row.process));
            });
        });
}

impl eframe::App for SilentWireApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let frame_start = Instant::now();
        self.refresh();
        let problem = self.monitoring_problem();

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(2.0);
            if let Some(problem) = &problem {
                ui.label(warning_text(ui, problem));
            }
            match &self.shown {
                Some(shown) => {
                    for warning in &shown.status.warnings {
                        ui.label(warning_text(ui, warning));
                    }
                    ui.label(shown.status.summary.as_str());
                }
                None if problem.is_none() => {
                    ui.label("Collecting connections…");
                }
                None => {}
            }
            ui.add_space(2.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(shown) = &self.shown {
                table(ui, &shown.rows);
            }
        });

        // Wake up periodically even without new data, so a stalled collector becomes
        // visible. New snapshots wake the UI immediately via the worker.
        ui.ctx().request_repaint_after(WATCHDOG);

        if let Some(stats) = &mut self.frame_stats {
            let since = self.shown.as_ref().map(|s| s.applied_at.elapsed());
            stats.record(frame_start.elapsed(), since);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(stats) = &self.frame_stats {
            eprintln!("{}", stats.summary());
        }
    }
}
