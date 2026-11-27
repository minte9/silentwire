//! The egui application: connection table and status line.
//!
//! The UI thread draws and does no I/O. Collection and conversion to display rows
//! happen on the collector thread (see [`crate::worker`]); the UI thread only frees the
//! previously shown rows when a new snapshot replaces them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use silentwire_core::Collector;

use crate::frame_stats::FrameStats;
use crate::view::{self, Cell, Prepared, Row};
use crate::worker::Worker;

/// Fixed refresh interval (D7).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// The UI wakes up at least this often, to keep "updated N s ago" current and to
/// detect a stalled or stopped collector promptly.
const WATCHDOG: Duration = Duration::from_secs(1);

const ROW_HEIGHT: f32 = 20.0;

/// The snapshot currently shown.
struct Shown {
    sequence: u64,
    applied_at: Instant,
    prepared: Arc<Prepared>,
}

pub struct SilentWireApp {
    started: Instant,
    worker: Result<Worker, String>,
    shown: Option<Shown>,
    frame_stats: Option<FrameStats>,
    /// Time since the last snapshot was applied, as of the previous frame (frame
    /// statistics are reported by eframe one frame late).
    previous_frame_since_applied: Option<Duration>,
}

impl SilentWireApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = cc.egui_ctx.clone();
        let worker = Worker::start(Collector::new(), REFRESH_INTERVAL, move || {
            ctx.request_repaint()
        })
        .map_err(|e| e.to_string());
        SilentWireApp {
            started: Instant::now(),
            worker,
            shown: None,
            frame_stats: FrameStats::from_env(),
            previous_frame_since_applied: None,
        }
    }

    /// Takes over a newer prepared snapshot from the worker, if any (cheap: shares the
    /// already converted rows).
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
            prepared: latest.prepared,
        });
        if let Some(report) = self
            .frame_stats
            .as_mut()
            .and_then(FrameStats::refresh_applied)
        {
            eprintln!("{report}");
        }
    }

    fn monitoring_problem(&self) -> Option<String> {
        view::monitoring_problem(
            self.worker.as_ref().err().map(String::as_str),
            self.worker.as_ref().is_ok_and(Worker::is_running),
            self.started.elapsed(),
            self.shown.as_ref().map(|s| s.applied_at.elapsed()),
        )
    }
}

fn warning_text(ui: &egui::Ui, text: &str) -> egui::RichText {
    egui::RichText::new(text).color(ui.visuals().warn_fg_color)
}

/// A single-line label that is shortened with an ellipsis if the column is narrow.
fn short_label(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(egui::Label::new(text).truncate())
}

/// A cell with an explanation or full text on hover. egui's own "full text" tooltip
/// for shortened labels is disabled when a hint exists, so only one tooltip appears.
fn cell(ui: &mut egui::Ui, cell: &Cell) {
    match &cell.hint {
        Some(hint) => {
            ui.add(
                egui::Label::new(cell.text.as_str())
                    .truncate()
                    .show_tooltip_when_elided(false),
            )
            .on_hover_text(hint.as_str());
        }
        None => {
            short_label(ui, &cell.text);
        }
    }
}

fn table(ui: &mut egui::Ui, rows: &[Row]) {
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(70.0).clip(true))
        .column(Column::exact(95.0).clip(true))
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
                    short_label(ui, row.protocol);
                });
                table_row.col(|ui| {
                    short_label(ui, &row.state);
                });
                table_row.col(|ui| {
                    short_label(ui, &row.local);
                });
                table_row.col(|ui| {
                    short_label(ui, &row.remote);
                });
                table_row.col(|ui| cell(ui, &row.user));
                table_row.col(|ui| cell(ui, &row.process));
            });
        });
}

impl eframe::App for SilentWireApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        // eframe reports the CPU time (UI and rendering) of the previous frame.
        if let (Some(stats), Some(cpu)) = (&mut self.frame_stats, frame.info().cpu_usage) {
            stats.record(
                Duration::from_secs_f32(cpu.max(0.0)),
                self.previous_frame_since_applied,
            );
        }

        self.refresh();
        let problem = self.monitoring_problem();

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(2.0);
            if let Some(problem) = &problem {
                ui.label(warning_text(ui, problem));
            }
            match &self.shown {
                Some(shown) => {
                    for warning in &shown.prepared.status.warnings {
                        ui.label(warning_text(ui, warning));
                    }
                    ui.label(format!(
                        "{} · {}",
                        shown.prepared.status.summary,
                        view::updated_text(shown.applied_at.elapsed())
                    ));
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
                table(ui, &shown.prepared.rows);
            }
        });

        // New snapshots wake the UI immediately via the worker; this keeps the status
        // line current and makes a stalled collector visible within about a second.
        ui.ctx().request_repaint_after(WATCHDOG);
        self.previous_frame_since_applied = self.shown.as_ref().map(|s| s.applied_at.elapsed());
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(stats) = &self.frame_stats {
            eprintln!("{} (incomplete block at exit)", stats.summary());
        }
    }
}
