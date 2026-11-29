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
use silentwire_core::filter::{Filter, StateCategory};

use crate::autostart::{Autostart, AutostartState, AutostartView};
use crate::frame_stats::FrameStats;
use crate::helper::{HelperCommand, HelperSession, HelperState, LiveSource};
use crate::history::{HistoryRow, HistoryStatus, HistoryView, Recorder};
use crate::notify::{Notifications, NotifyStatus, NotifyView};
use crate::view::{self, Cell, Prepared, Row};
use crate::worker::Worker;
use silentwire_core::Severity;

/// Fixed refresh interval (D7).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// The UI wakes up at least this often, to keep "updated N s ago" current and to
/// detect a stalled or stopped collector promptly.
const WATCHDOG: Duration = Duration::from_secs(1);

const ROW_HEIGHT: f32 = 20.0;

/// Frames on which `--minimized` asks the window manager to minimize the window.
const MINIMIZE_ATTEMPTS: u8 = 10;

const SHOW_ALL_HINT: &str = "Shows which process owns every connection, including those of \
other users and system services. Asks for an administrator password; a small separate \
helper then reads this information. The window itself keeps running as your user. \
The helper stops when you click Stop or close the window.";

const ACTIVE_HINT: &str = "A separate helper with elevated rights is reading which \
process owns each connection. It only reads this information, sends nothing anywhere \
and changes nothing. Click Stop to end it.";

const HISTORY_HINT: &str = "Flags recorded on this computer, newest first (times in UTC). \
Flags are kept for 30 days, and the list of programs and listening ports seen so far for \
90 days after their last use, in a private file in your home folder. Nothing is sent \
anywhere.";

const CLEAR_QUESTION: &str = "Delete all history and restart learning? Recorded flags and \
the list of programs and listeners seen so far are removed. This cannot be undone.";

/// Start options from the command line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// `--no-history`: no history file is created, opened or written (FR-006).
    pub no_history: bool,
    /// `--no-notifications`: no desktop notifications this run (FR-007).
    pub no_notifications: bool,
    /// `--minimized`: start with the window minimized (FR-008).
    pub minimized: bool,
}

const NOTIFY_HINT: &str = "Show a desktop notification when a Warning or new network \
activity (DET-010, DET-011) appears, also while this window is minimized. Applies to \
this run only.";

/// The snapshot currently shown.
struct Shown {
    sequence: u64,
    applied_at: Instant,
    prepared: Arc<Prepared>,
    helper: HelperState,
    history: HistoryView,
    notifications: NotifyView,
    autostart: AutostartView,
}

pub struct SilentWireApp {
    started: Instant,
    worker: Result<Worker, String>,
    shown: Option<Shown>,
    frame_stats: Option<FrameStats>,
    /// Time since the last snapshot was applied, as of the previous frame (frame
    /// statistics are reported by eframe one frame late).
    previous_frame_since_applied: Option<Duration>,
    /// Current filter choices (FR-002); not saved between runs.
    filter: Filter,
    /// Raw contents of the search field.
    search_input: String,
    /// Rows passing the filter (recomputed only when snapshot or filter change).
    visible: view::VisibleRows,
    /// The History view is open (FR-006).
    show_history: bool,
    /// The "Clear history" confirmation is open.
    confirm_clear: bool,
    /// The user's choice in the "Notify" checkbox (FR-007).
    notify_wanted: bool,
    /// Notifications sent as of the last attention request.
    notified_seen: u64,
    /// `--minimized`: attempts left to minimize the new window.
    minimize_attempts: u8,
}

impl SilentWireApp {
    pub fn new(cc: &eframe::CreationContext<'_>, options: Options) -> Self {
        let ctx = cc.egui_ctx.clone();
        let source = LiveSource::new(Collector::new(), HelperSession::installed());
        // The history is opened on the collector thread (ADR-0008 §3).
        let no_history = options.no_history;
        let recorder = move || {
            if no_history {
                Recorder::disabled()
            } else {
                Recorder::open_default()
            }
        };
        let no_notifications = options.no_notifications;
        let notifications = move || {
            if no_notifications {
                Notifications::disabled()
            } else {
                Notifications::installed()
            }
        };
        let worker = Worker::start(
            source,
            recorder,
            notifications,
            Autostart::current_user,
            REFRESH_INTERVAL,
            move || ctx.request_repaint(),
        )
        .map_err(|e| e.to_string());
        SilentWireApp {
            started: Instant::now(),
            worker,
            shown: None,
            frame_stats: FrameStats::from_env(),
            previous_frame_since_applied: None,
            filter: Filter::default(),
            search_input: String::new(),
            visible: view::VisibleRows::default(),
            show_history: false,
            confirm_clear: false,
            notify_wanted: !options.no_notifications,
            notified_seen: 0,
            minimize_attempts: if options.minimized {
                MINIMIZE_ATTEMPTS
            } else {
                0
            },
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
            helper: latest.helper,
            history: latest.history,
            notifications: latest.notifications,
            autostart: latest.autostart,
        });
        if let Some(report) = self
            .frame_stats
            .as_mut()
            .and_then(FrameStats::refresh_applied)
        {
            eprintln!("{report}");
        }
    }

    /// Recomputes the visible rows if the snapshot or the filter changed.
    fn update_visible(&mut self) {
        if let Some(shown) = &self.shown {
            self.visible
                .update(shown.sequence, &shown.prepared.keys, &self.filter);
        }
    }

    /// The filter bar (FR-002). Changes take effect in the same frame.
    fn filter_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.filter.flagged_only, "Flagged only");
            ui.separator();
            ui.checkbox(&mut self.filter.tcp, "TCP");
            ui.checkbox(&mut self.filter.udp, "UDP");
            ui.separator();
            ui.checkbox(&mut self.filter.ipv4, "IPv4");
            ui.checkbox(&mut self.filter.ipv6, "IPv6").on_hover_text(
                "Sockets of the IPv6 family. IPv6 sockets can also carry IPv4 connections \
                 (shown as ::ffff:a.b.c.d); these count as IPv6.",
            );
            ui.separator();
            let filter = &mut self.filter;
            // Keep the menu open while ticking several states; close on a click outside.
            let config = egui::containers::menu::MenuConfig::new()
                .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
            egui::containers::menu::MenuButton::new(view::state_menu_text(filter))
                .config(config)
                .ui(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("All").clicked() {
                            StateCategory::ALL
                                .iter()
                                .for_each(|&c| filter.set_state_shown(c, true));
                        }
                        if ui.button("None").clicked() {
                            StateCategory::ALL
                                .iter()
                                .for_each(|&c| filter.set_state_shown(c, false));
                        }
                    });
                    for category in StateCategory::ALL {
                        let mut shown = filter.state_shown(category);
                        if ui.checkbox(&mut shown, category.label()).changed() {
                            filter.set_state_shown(category, shown);
                        }
                    }
                });
            ui.separator();
            ui.checkbox(&mut self.filter.show_loopback, "Show loopback");
            ui.separator();
            ui.label("Search:");
            let search = ui.add(
                egui::TextEdit::singleline(&mut self.search_input)
                    .hint_text("process, PID, user, UID, address, port")
                    .desired_width(260.0),
            );
            if search.changed() {
                self.filter.set_search(&self.search_input);
            }
            let clear = egui::Button::new("Clear filters");
            let anything_to_clear = !self.filter.is_default() || !self.search_input.is_empty();
            if ui.add_enabled(anything_to_clear, clear).clicked() {
                self.filter = Filter::default();
                self.search_input.clear();
            }
            ui.separator();
            ui.toggle_value(&mut self.show_history, "History")
                .on_hover_text(HISTORY_HINT);
            let status = self.shown.as_ref().map(|s| s.notifications.status);
            let usable = matches!(status, Some(NotifyStatus::On | NotifyStatus::Off));
            let checkbox = egui::Checkbox::new(&mut self.notify_wanted, "Notify");
            if ui
                .add_enabled(usable, checkbox)
                .on_hover_text(NOTIFY_HINT)
                .changed()
                && let Ok(worker) = &self.worker
            {
                worker.set_notifications(self.notify_wanted);
            }
            if let Some(view) = self.shown.as_ref().map(|s| s.autostart) {
                let state = view.state;
                let mut on = state == AutostartState::On;
                let checkbox = egui::Checkbox::new(&mut on, "Start at login");
                if ui
                    .add_enabled(state.usable(), checkbox)
                    .on_hover_text(state.hint())
                    .on_disabled_hover_text(state.hint())
                    .changed()
                    && let Ok(worker) = &self.worker
                {
                    worker.set_autostart(on);
                }
                if let Some(message) = view.error.or(state.note()) {
                    ui.label(warning_text(ui, message));
                }
            }
        });
    }

    /// Asks the desktop to highlight the window when a notification was sent while it
    /// is not focused (FR-007).
    fn request_attention(&mut self, ctx: &egui::Context) {
        let Some(sent) = self.shown.as_ref().map(|s| s.notifications.sent) else {
            return;
        };
        if sent > self.notified_seen {
            self.notified_seen = sent;
            let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
            if !focused {
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
        }
    }

    /// The History view (FR-006): recorded flags, newest first, and Clear history.
    fn history_panel(&mut self, ui: &mut egui::Ui, history: &HistoryView) {
        ui.horizontal(|ui| {
            ui.strong("History");
            ui.label(history.status.text());
            let clear = egui::Button::new("Clear history…");
            if ui.add_enabled(history.status.is_active(), clear).clicked() {
                self.confirm_clear = true;
            }
        });
        match &history.status {
            HistoryStatus::Off | HistoryStatus::Unavailable(_) => {}
            _ if history.rows.is_empty() => {
                ui.label("Nothing recorded yet.");
            }
            _ => history_table(ui, &history.rows),
        }
    }

    /// Confirmation before deleting all history.
    fn clear_confirmation(&mut self, ctx: &egui::Context) {
        if !self.confirm_clear {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("clear-history")).show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.label(CLEAR_QUESTION);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Delete history").clicked() {
                    if let Ok(worker) = &self.worker {
                        worker.clear_history();
                    }
                    self.confirm_clear = false;
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_clear = false;
                }
            });
        });
        if modal.should_close() {
            self.confirm_clear = false;
        }
    }

    /// "Show all processes" controls (FR-004): what is shown depends on the helper's
    /// state; clicks are passed to the collector thread.
    fn helper_controls(&self, ui: &mut egui::Ui, state: &HelperState) {
        let Ok(worker) = &self.worker else { return };
        ui.horizontal_wrapped(|ui| match state {
            HelperState::Off | HelperState::Ended(_) => {
                if let HelperState::Ended(message) = state {
                    ui.label(warning_text(ui, message));
                }
                if ui
                    .button("Show all processes…")
                    .on_hover_text(SHOW_ALL_HINT)
                    .clicked()
                {
                    worker.send(HelperCommand::Start);
                }
            }
            HelperState::Starting => {
                ui.label("Waiting for administrator authentication…");
                if ui.button("Cancel").clicked() {
                    worker.send(HelperCommand::Stop);
                }
            }
            HelperState::Active => {
                ui.label(egui::RichText::new("Administrator access active").strong())
                    .on_hover_text(ACTIVE_HINT);
                if ui.button("Stop").clicked() {
                    worker.send(HelperCommand::Stop);
                }
            }
        });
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

/// The FLAG cell: coloured severity text with all findings on hover (FR-003).
fn flag(ui: &mut egui::Ui, row: &Row) {
    let Some(severity) = row.severity else { return };
    let color = match severity {
        Severity::Warning => ui.visuals().warn_fg_color,
        Severity::Info => ui.visuals().hyperlink_color,
    };
    let response = ui.add(
        egui::Label::new(
            egui::RichText::new(row.flag.text.as_str())
                .color(color)
                .strong(),
        )
        .truncate()
        .show_tooltip_when_elided(false),
    );
    if let Some(hint) = &row.flag.hint {
        response.on_hover_text(hint.as_str());
    }
}

fn history_table(ui: &mut egui::Ui, rows: &[HistoryRow]) {
    TableBuilder::new(ui)
        .id_salt("history-table")
        .striped(true)
        .resizable(true)
        .column(Column::exact(150.0).clip(true))
        .column(Column::exact(150.0).clip(true))
        .column(Column::exact(70.0).clip(true))
        .column(Column::exact(70.0).clip(true))
        .column(Column::remainder().at_least(120.0).clip(true))
        .header(ROW_HEIGHT + 4.0, |mut header| {
            for title in [
                "FIRST SEEN (UTC)",
                "LAST SEEN (UTC)",
                "SEVERITY",
                "RULE",
                "EXPLANATION",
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
                    short_label(ui, &row.first_seen);
                });
                table_row.col(|ui| {
                    short_label(ui, &row.last_seen);
                });
                table_row.col(|ui| {
                    let color = match row.severity {
                        Some(Severity::Warning) => ui.visuals().warn_fg_color,
                        Some(Severity::Info) => ui.visuals().hyperlink_color,
                        None => ui.visuals().text_color(),
                    };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(row.severity_text.as_str()).color(color),
                        )
                        .truncate(),
                    );
                });
                table_row.col(|ui| {
                    short_label(ui, &row.rule);
                });
                table_row.col(|ui| {
                    ui.add(
                        egui::Label::new(row.explanation.as_str())
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(row.explanation.as_str());
                });
            });
        });
}

fn table(ui: &mut egui::Ui, rows: &[Row], visible: &[usize]) {
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::exact(70.0).clip(true))
        .column(Column::exact(70.0).clip(true))
        .column(Column::exact(95.0).clip(true))
        .column(Column::initial(230.0).at_least(80.0).clip(true))
        .column(Column::initial(230.0).at_least(80.0).clip(true))
        .column(Column::initial(200.0).at_least(60.0).clip(true))
        .column(Column::remainder().at_least(80.0).clip(true))
        .header(ROW_HEIGHT + 4.0, |mut header| {
            for title in [
                "FLAG",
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
            body.rows(ROW_HEIGHT, visible.len(), |mut table_row| {
                let Some(row) = visible.get(table_row.index()).and_then(|&i| rows.get(i)) else {
                    return;
                };
                table_row.col(|ui| flag(ui, row));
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
    /// Runs before every frame and also while the window is minimized (when the worker
    /// requests a repaint), so new data is taken over and the attention request for a
    /// notification is made even then (FR-007).
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.minimize_attempts > 0 {
            // eframe has no "start minimized": ask on the first frames until the window
            // manager reports the window minimized (bounded, FR-008).
            if ctx.input(|i| i.viewport().minimized) == Some(true) {
                self.minimize_attempts = 0;
            } else {
                self.minimize_attempts -= 1;
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
        }
        self.refresh();
        self.request_attention(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        // eframe reports the CPU time (UI and rendering) of the previous frame.
        if let (Some(stats), Some(cpu)) = (&mut self.frame_stats, frame.info().cpu_usage) {
            stats.record(
                Duration::from_secs_f32(cpu.max(0.0)),
                self.previous_frame_since_applied,
            );
        }

        let problem = self.monitoring_problem();

        egui::Panel::top("filters").show(ui, |ui| {
            ui.add_space(4.0);
            self.filter_bar(ui);
            ui.add_space(2.0);
        });
        self.update_visible();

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
                        "{} · {} · {} · {}",
                        view::counts_text(self.visible.indices().len(), shown.prepared.rows.len()),
                        view::flagged_text(shown.prepared.status.flagged),
                        shown.prepared.status.summary,
                        view::updated_text(shown.applied_at.elapsed())
                    ));
                    let status = &shown.history.status;
                    let notify = shown.notifications.status;
                    let text = format!("{} · {}", status.text(), notify.text());
                    if matches!(status, HistoryStatus::Unavailable(_))
                        || matches!(notify, NotifyStatus::Unavailable(_))
                    {
                        ui.label(warning_text(ui, &text));
                    } else {
                        ui.label(text);
                    }
                    self.helper_controls(ui, &shown.helper);
                }
                None if problem.is_none() => {
                    ui.label("Collecting connections…");
                }
                None => {}
            }
            ui.add_space(2.0);
        });

        if self.show_history
            && let Some(history) = self.shown.as_ref().map(|s| s.history.clone())
        {
            egui::Panel::bottom("history")
                .resizable(true)
                .default_size(260.0)
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    self.history_panel(ui, &history);
                });
        }
        self.clear_confirmation(ui.ctx());

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(shown) = &self.shown {
                if self.visible.indices().is_empty() && !shown.prepared.rows.is_empty() {
                    ui.label("No connections match the filters.");
                } else {
                    table(ui, &shown.prepared.rows, self.visible.indices());
                }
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
