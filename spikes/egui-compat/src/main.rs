//! ADR-0003 compatibility spike: minimal eframe window with a 5,000-row virtualised
//! table, a text field (keyboard) and a button (mouse).
//!
//! Environment:
//! - `SPIKE_EXIT_AFTER=<seconds>`: close automatically (for scripted runs).
//! - On exit, frame-time statistics of `ui()` are printed to stderr.

use std::time::{Duration, Instant};

use eframe::egui;
use egui_extras::{Column, TableBuilder};

const ROWS: usize = 5_000;

struct Spike {
    text: String,
    clicks: u32,
    started: Instant,
    exit_after: Option<Duration>,
    frame_times: Vec<Duration>,
}

impl Spike {
    fn new() -> Self {
        let exit_after = std::env::var("SPIKE_EXIT_AFTER")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs);
        Spike {
            text: String::new(),
            clicks: 0,
            started: Instant::now(),
            exit_after,
            frame_times: Vec::new(),
        }
    }
}

impl eframe::App for Spike {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let frame_start = Instant::now();
        let ctx = ui.ctx().clone();

        egui::Panel::top("controls").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Type here:");
                ui.text_edit_singleline(&mut self.text);
                if ui.button("Click me").clicked() {
                    self.clicks += 1;
                }
                ui.label(format!("clicks: {}", self.clicks));
            });
            ui.label("Text check: ASCII, Ünïcödé, Ελληνικά, Кириллица, 2001:db8::1, ⚠");
        });

        egui::CentralPanel::default().show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .column(Column::exact(60.0))
                .column(Column::exact(70.0))
                .column(Column::initial(220.0))
                .column(Column::initial(220.0))
                .column(Column::remainder())
                .header(22.0, |mut header| {
                    for title in ["PROTO", "STATE", "LOCAL", "REMOTE", "USER"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(18.0, ROWS, |mut row| {
                        let i = row.index();
                        row.col(|ui| {
                            ui.label(if i % 3 == 0 { "udp" } else { "tcp" });
                        });
                        row.col(|ui| {
                            ui.label("ESTAB");
                        });
                        row.col(|ui| {
                            ui.label(format!("192.0.2.{}:{}", i % 255, 40000 + i));
                        });
                        row.col(|ui| {
                            ui.label(format!("[2001:db8::{:x}]:443", i));
                        });
                        row.col(|ui| {
                            ui.label("user");
                        });
                    });
                });
        });

        self.frame_times.push(frame_start.elapsed());
        if let Some(limit) = self.exit_after {
            if self.started.elapsed() >= limit {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                // Wake up once per second so the timed exit happens without input.
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let mut sorted = self.frame_times.clone();
        sorted.sort_unstable();
        let pick = |p: usize| {
            let rank = (p * sorted.len()).div_ceil(100).max(1);
            sorted.get(rank - 1).copied().unwrap_or_default()
        };
        eprintln!(
            "frames: {}  median: {:?}  p95: {:?}  max: {:?}",
            sorted.len(),
            pick(50),
            pick(95),
            sorted.last().copied().unwrap_or_default()
        );
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SilentWire egui spike")
            .with_inner_size([1000.0, 700.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SilentWire egui spike",
        options,
        Box::new(|_cc| Ok(Box::new(Spike::new()))),
    )
}
