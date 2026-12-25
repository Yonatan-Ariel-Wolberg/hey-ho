//! **`TrackBoard`** — Offline Kanban Board, WIP-Limit Monitor, Milestone Gantt SVG & Deadline Calculator.
//!
//! - **Crate / Layer:** `heyho-core` (Exclusive `hey-ho` Project & Milestone Tracking Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; persists Markdown
//!   and JSON boards atomically via `atomic_write`, validates ISO `YYYY-MM-DD` dates with exact
//!   proleptic Gregorian arithmetic, and validates generated Gantt SVGs via `xml_escape` + `validate_well_formed_xml`.
//! - **Key Public APIs:** `TrackBoard` (`KanbanBoard`), `CardPriority`, `DeadlineUrgency`,
//!   `KanbanCard`, `KanbanColumn`, `WipWarning`, `GanttMilestone`, `DeadlineCountdown`,
//!   `days_between_dates`, `calculate_deadline_countdown`, `render_gantt_svg`.
//!
//! Tracks manuscript/research tasks across WIP-bounded Kanban columns, computes calendar-exact
//! deadline urgency tiers, and renders standalone dependency-aware milestone Gantt SVG timelines.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::knowledge_graph::civil_from_days;
use crate::snowflake::parse_ymd_to_days;
use crate::xml::{validate_well_formed_xml, xml_escape};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Locked product alias for [`KanbanBoard`].
pub type TrackBoard = KanbanBoard;

/// Task priority tier on a [`KanbanCard`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum CardPriority {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl CardPriority {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" | "p3" => Self::Low,
            "high" | "p1" => Self::High,
            "critical" | "urgent" | "p0" => Self::Critical,
            _ => Self::Medium,
        }
    }
}

/// One card tracked inside a [`KanbanColumn`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KanbanCard {
    pub id: String,
    pub title: String,
    pub description: String,
    pub priority: CardPriority,
    pub tags: Vec<String>,
    pub assignee: Option<String>,
    pub start_date: Option<String>,
    pub due_date: Option<String>,
    pub progress_pct: u8,
    pub completed: bool,
}

/// One vertical column on a [`KanbanBoard`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KanbanColumn {
    pub id: String,
    pub title: String,
    pub wip_limit: Option<usize>,
    pub cards: Vec<KanbanCard>,
}

/// Warning emitted when a column exceeds its configured work-in-progress (WIP) limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipWarning {
    pub column_id: String,
    pub column_title: String,
    pub current_count: usize,
    pub wip_limit: usize,
    pub message: String,
}

/// One scheduled milestone bar rendered by [`render_gantt_svg`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GanttMilestone {
    pub id: String,
    pub title: String,
    pub start_date: String,
    pub end_date: String,
    pub progress_pct: u8,
    pub category: String,
    pub assignee: Option<String>,
    pub depends_on: Vec<String>,
}

/// Urgency band derived by [`calculate_deadline_countdown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadlineUrgency {
    Overdue,
    DueToday,
    Critical,
    Soon,
    Upcoming,
    OnTrack,
}

/// Result of [`calculate_deadline_countdown`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadlineCountdown {
    pub today: String,
    pub deadline: String,
    pub days_remaining: i64,
    pub weeks_remaining: i64,
    pub extra_days: i64,
    pub is_overdue: bool,
    pub is_due_today: bool,
    pub urgency: DeadlineUrgency,
    pub summary: String,
}

/// Offline Kanban & milestone tracking board (**TrackBoard**).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KanbanBoard {
    pub title: String,
    pub columns: Vec<KanbanColumn>,
    pub milestones: Vec<GanttMilestone>,
}

impl KanbanBoard {
    /// Creates an empty TrackBoard.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            columns: Vec::new(),
            milestones: Vec::new(),
        }
    }

    /// Appends a column to the board.
    pub fn add_column(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        wip_limit: Option<usize>,
    ) {
        self.columns.push(KanbanColumn {
            id: id.into(),
            title: title.into(),
            wip_limit,
            cards: Vec::new(),
        });
    }

    /// Adds a card to `column_id`, returning `Ok(Some(WipWarning))` if the column now exceeds WIP.
    pub fn add_card(&mut self, column_id: &str, card: KanbanCard) -> Result<Option<WipWarning>> {
        let col = self
            .columns
            .iter_mut()
            .find(|c| c.id == column_id)
            .ok_or_else(|| {
                HeyHoError::NotFound(format!("kanban column '{column_id}' not found"))
            })?;
        col.cards.push(card);
        Ok(column_wip_warning(col))
    }

    /// Moves `card_id` from its current column to `target_column_id` at optional `position`.
    /// Returns `Ok(Some(WipWarning))` when the destination column exceeds its WIP limit.
    pub fn move_card(
        &mut self,
        card_id: &str,
        target_column_id: &str,
        position: Option<usize>,
    ) -> Result<Option<WipWarning>> {
        if !self.columns.iter().any(|c| c.id == target_column_id) {
            return Err(HeyHoError::NotFound(format!(
                "target kanban column '{target_column_id}' not found"
            )));
        }
        // Look up source card position before mutating any column so a missing card ID leaves
        // the board completely unchanged (atomic move semantics).
        let mut found: Option<(usize, usize)> = None;
        for (ci, col) in self.columns.iter().enumerate() {
            if let Some(ki) = col.cards.iter().position(|k| k.id == card_id) {
                found = Some((ci, ki));
                break;
            }
        }
        let (src_ci, src_ki) = found
            .ok_or_else(|| HeyHoError::NotFound(format!("kanban card '{card_id}' not found")))?;
        let card = self.columns[src_ci].cards.remove(src_ki);

        let dst_col = self
            .columns
            .iter_mut()
            .find(|c| c.id == target_column_id)
            .ok_or_else(|| {
                HeyHoError::NotFound(format!(
                    "target kanban column '{target_column_id}' not found"
                ))
            })?;
        let insert_idx = position
            .unwrap_or(dst_col.cards.len())
            .min(dst_col.cards.len());
        dst_col.cards.insert(insert_idx, card);
        Ok(column_wip_warning(dst_col))
    }

    /// Returns all active WIP-limit violations across the board.
    #[must_use]
    pub fn wip_warnings(&self) -> Vec<WipWarning> {
        self.columns.iter().filter_map(column_wip_warning).collect()
    }

    /// Returns all non-completed cards whose `due_date` is before `today_ymd`.
    pub fn overdue_cards(
        &self,
        today_ymd: &str,
    ) -> Result<Vec<(&KanbanColumn, &KanbanCard, DeadlineCountdown)>> {
        let mut out = Vec::new();
        for col in &self.columns {
            for card in &col.cards {
                if card.completed {
                    continue;
                }
                if let Some(ref due) = card.due_date {
                    let cd = calculate_deadline_countdown(today_ymd, due)?;
                    if cd.is_overdue {
                        out.push((col, card, cd));
                    }
                }
            }
        }
        out.sort_by_key(|(_, _, cd)| cd.days_remaining);
        Ok(out)
    }

    /// Extracts schedulable [`GanttMilestone`] bars from board milestones plus cards with start/due dates.
    #[must_use]
    pub fn to_gantt_milestones(&self) -> Vec<GanttMilestone> {
        let mut out = self.milestones.clone();
        for col in &self.columns {
            for card in &col.cards {
                if let (Some(ref s), Some(ref d)) = (&card.start_date, &card.due_date) {
                    if !out.iter().any(|m| m.id == card.id) {
                        out.push(GanttMilestone {
                            id: card.id.clone(),
                            title: card.title.clone(),
                            start_date: s.clone(),
                            end_date: d.clone(),
                            progress_pct: if card.completed {
                                100
                            } else {
                                card.progress_pct.min(100)
                            },
                            category: col.title.clone(),
                            assignee: card.assignee.clone(),
                            depends_on: Vec::new(),
                        });
                    }
                }
            }
        }
        out
    }

    /// Renders this board's milestones as a standalone SVG Gantt chart.
    pub fn render_gantt_svg(&self, today_ymd: Option<&str>) -> Result<String> {
        let milestones = self.to_gantt_milestones();
        render_gantt_svg(&self.title, &milestones, today_ymd)
    }

    /// Serializes this Kanban board to human-readable Markdown with column WIP tags and card metadata.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!("# {}\n\n", self.title);
        for col in &self.columns {
            out.push_str(&format!("## {} [col:{}]", col.title, col.id));
            if let Some(wip) = col.wip_limit {
                out.push_str(&format!(" [wip:{wip}]"));
            }
            out.push('\n');
            for card in &col.cards {
                let mark = if card.completed { "x" } else { " " };
                out.push_str(&format!(
                    "- [{mark}] [id:{}] [P:{}] {}",
                    card.id,
                    card.priority.as_str(),
                    card.title
                ));
                if let Some(ref assignee) = card.assignee {
                    out.push_str(&format!(" (@{assignee})"));
                }
                if let Some(ref start) = card.start_date {
                    out.push_str(&format!(" [start:{start}]"));
                }
                if let Some(ref due) = card.due_date {
                    out.push_str(&format!(" [due:{due}]"));
                }
                if card.progress_pct > 0 {
                    out.push_str(&format!(" [progress:{}%]", card.progress_pct.min(100)));
                }
                for tag in &card.tags {
                    out.push_str(&format!(" #{tag}"));
                }
                out.push('\n');
                if !card.description.trim().is_empty() {
                    for desc_line in card.description.lines() {
                        out.push_str(&format!("  > {desc_line}\n"));
                    }
                }
            }
            out.push('\n');
        }
        out
    }

    /// Parses a [`KanbanBoard`] from Markdown produced by [`Self::to_markdown`] or hand-authored lists.
    pub fn from_markdown(md: &str) -> Result<Self> {
        let mut board = Self::new("TrackBoard");
        let mut col_seq = 0usize;
        let mut card_seq = 0usize;

        for raw_line in md.lines() {
            let line = raw_line.trim_end();
            let trimmed = line.trim();
            if let Some(title) = trimmed.strip_prefix("# ") {
                board.title = title.trim().to_string();
                continue;
            }
            if let Some(heading) = trimmed.strip_prefix("## ") {
                col_seq += 1;
                let (col_title, col_id, wip_limit) = parse_column_heading(heading, col_seq);
                board.add_column(col_id, col_title, wip_limit);
                continue;
            }
            if let Some(desc) = trimmed.strip_prefix("> ") {
                if let Some(col) = board.columns.last_mut() {
                    if let Some(card) = col.cards.last_mut() {
                        if !card.description.is_empty() {
                            card.description.push('\n');
                        }
                        card.description.push_str(desc);
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed
                .strip_prefix("- [ ] ")
                .or_else(|| trimmed.strip_prefix("- [x] "))
                .or_else(|| trimmed.strip_prefix("- [X] "))
            {
                let completed = trimmed.starts_with("- [x] ") || trimmed.starts_with("- [X] ");
                card_seq += 1;
                if board.columns.is_empty() {
                    board.add_column("col_1", "Backlog", None);
                }
                let card = parse_markdown_card(rest, completed, card_seq);
                if let Some(col) = board.columns.last_mut() {
                    col.cards.push(card);
                }
            }
        }
        Ok(board)
    }

    /// Atomically saves this board as Markdown.
    pub fn save_markdown(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_markdown())
    }

    /// Loads a board from Markdown on disk.
    pub fn load_markdown(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Self::from_markdown(&raw)
    }

    /// Serializes this TrackBoard to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-trackboard-v1".into()),
        );
        root.insert("title".into(), JsonValue::String(self.title.clone()));
        root.insert(
            "columns".into(),
            JsonValue::Array(
                self.columns
                    .iter()
                    .map(|col| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(col.id.clone()));
                        m.insert("title".into(), JsonValue::String(col.title.clone()));
                        if let Some(wip) = col.wip_limit {
                            m.insert("wip_limit".into(), JsonValue::Number(wip as f64));
                        }
                        m.insert(
                            "cards".into(),
                            JsonValue::Array(
                                col.cards
                                    .iter()
                                    .map(|c| {
                                        let mut cm = BTreeMap::new();
                                        cm.insert("id".into(), JsonValue::String(c.id.clone()));
                                        cm.insert(
                                            "title".into(),
                                            JsonValue::String(c.title.clone()),
                                        );
                                        cm.insert(
                                            "description".into(),
                                            JsonValue::String(c.description.clone()),
                                        );
                                        cm.insert(
                                            "priority".into(),
                                            JsonValue::String(c.priority.as_str().into()),
                                        );
                                        cm.insert(
                                            "tags".into(),
                                            JsonValue::Array(
                                                c.tags
                                                    .iter()
                                                    .map(|t| JsonValue::String(t.clone()))
                                                    .collect(),
                                            ),
                                        );
                                        if let Some(ref a) = c.assignee {
                                            cm.insert(
                                                "assignee".into(),
                                                JsonValue::String(a.clone()),
                                            );
                                        }
                                        if let Some(ref s) = c.start_date {
                                            cm.insert(
                                                "start_date".into(),
                                                JsonValue::String(s.clone()),
                                            );
                                        }
                                        if let Some(ref d) = c.due_date {
                                            cm.insert(
                                                "due_date".into(),
                                                JsonValue::String(d.clone()),
                                            );
                                        }
                                        cm.insert(
                                            "progress_pct".into(),
                                            JsonValue::Number(f64::from(c.progress_pct)),
                                        );
                                        cm.insert("completed".into(), JsonValue::Bool(c.completed));
                                        JsonValue::Object(cm)
                                    })
                                    .collect(),
                            ),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert(
            "milestones".into(),
            JsonValue::Array(
                self.milestones
                    .iter()
                    .map(|ms| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(ms.id.clone()));
                        m.insert("title".into(), JsonValue::String(ms.title.clone()));
                        m.insert(
                            "start_date".into(),
                            JsonValue::String(ms.start_date.clone()),
                        );
                        m.insert("end_date".into(), JsonValue::String(ms.end_date.clone()));
                        m.insert(
                            "progress_pct".into(),
                            JsonValue::Number(f64::from(ms.progress_pct)),
                        );
                        m.insert("category".into(), JsonValue::String(ms.category.clone()));
                        if let Some(ref a) = ms.assignee {
                            m.insert("assignee".into(), JsonValue::String(a.clone()));
                        }
                        m.insert(
                            "depends_on".into(),
                            JsonValue::Array(
                                ms.depends_on
                                    .iter()
                                    .map(|d| JsonValue::String(d.clone()))
                                    .collect(),
                            ),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }

    /// Parses a [`KanbanBoard`] from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "TrackBoard JSON root must be an object".into(),
            ));
        }
        let mut board = Self::new(get_str(val, "title"));
        if let Some(arr) = val.get("columns").and_then(JsonValue::as_array) {
            for col in arr {
                let mut cards = Vec::new();
                if let Some(carr) = col.get("cards").and_then(JsonValue::as_array) {
                    for c in carr {
                        cards.push(KanbanCard {
                            id: get_str(c, "id"),
                            title: get_str(c, "title"),
                            description: get_str(c, "description"),
                            priority: CardPriority::parse(&get_str(c, "priority")),
                            tags: json_to_str_vec(c.get("tags")),
                            assignee: c
                                .get("assignee")
                                .and_then(JsonValue::as_str)
                                .map(ToString::to_string),
                            start_date: c
                                .get("start_date")
                                .and_then(JsonValue::as_str)
                                .map(ToString::to_string),
                            due_date: c
                                .get("due_date")
                                .and_then(JsonValue::as_str)
                                .map(ToString::to_string),
                            progress_pct: c
                                .get("progress_pct")
                                .and_then(JsonValue::as_u64)
                                .map(|n| n.min(100) as u8)
                                .unwrap_or(0),
                            completed: c
                                .get("completed")
                                .and_then(JsonValue::as_bool)
                                .unwrap_or(false),
                        });
                    }
                }
                board.columns.push(KanbanColumn {
                    id: get_str(col, "id"),
                    title: get_str(col, "title"),
                    wip_limit: col
                        .get("wip_limit")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n as usize),
                    cards,
                });
            }
        }
        if let Some(arr) = val.get("milestones").and_then(JsonValue::as_array) {
            for ms in arr {
                board.milestones.push(GanttMilestone {
                    id: get_str(ms, "id"),
                    title: get_str(ms, "title"),
                    start_date: get_str(ms, "start_date"),
                    end_date: get_str(ms, "end_date"),
                    progress_pct: ms
                        .get("progress_pct")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n.min(100) as u8)
                        .unwrap_or(0),
                    category: get_str(ms, "category"),
                    assignee: ms
                        .get("assignee")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    depends_on: json_to_str_vec(ms.get("depends_on")),
                });
            }
        }
        Ok(board)
    }

    /// Atomically saves this board as JSON.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads a board from JSON on disk.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

/// Computes exact signed calendar days between `start_ymd` and `end_ymd` (`end - start`).
pub fn days_between_dates(start_ymd: &str, end_ymd: &str) -> Result<i64> {
    let a = parse_ymd_to_days(start_ymd)?;
    let b = parse_ymd_to_days(end_ymd)?;
    Ok(b - a)
}

/// Computes a structured deadline countdown and urgency band from `today_ymd` to `deadline_ymd`.
pub fn calculate_deadline_countdown(
    today_ymd: &str,
    deadline_ymd: &str,
) -> Result<DeadlineCountdown> {
    let days_remaining = days_between_dates(today_ymd, deadline_ymd)?;
    let abs_days = days_remaining.abs();
    let weeks_remaining = abs_days / 7;
    let extra_days = abs_days % 7;
    let is_overdue = days_remaining < 0;
    let is_due_today = days_remaining == 0;

    let urgency = if is_overdue {
        DeadlineUrgency::Overdue
    } else if is_due_today {
        DeadlineUrgency::DueToday
    } else if days_remaining <= 3 {
        DeadlineUrgency::Critical
    } else if days_remaining <= 14 {
        DeadlineUrgency::Soon
    } else if days_remaining <= 30 {
        DeadlineUrgency::Upcoming
    } else {
        DeadlineUrgency::OnTrack
    };

    let summary = if is_due_today {
        "Due today".to_string()
    } else if is_overdue {
        format!(
            "Overdue by {} day{} ({}w {}d)",
            abs_days,
            if abs_days == 1 { "" } else { "s" },
            weeks_remaining,
            extra_days
        )
    } else {
        format!(
            "{} day{} remaining ({}w {}d)",
            days_remaining,
            if days_remaining == 1 { "" } else { "s" },
            weeks_remaining,
            extra_days
        )
    };

    Ok(DeadlineCountdown {
        today: today_ymd.to_string(),
        deadline: deadline_ymd.to_string(),
        days_remaining,
        weeks_remaining,
        extra_days,
        is_overdue,
        is_due_today,
        urgency,
        summary,
    })
}

/// Generates a clean standalone Milestone Gantt chart SVG with progress overlays,
/// dependency connectors, date grid ticks, and an optional "Today" marker line.
pub fn render_gantt_svg(
    title: &str,
    milestones: &[GanttMilestone],
    today_ymd: Option<&str>,
) -> Result<String> {
    if milestones.is_empty() {
        let svg = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 640 160\" width=\"640\" height=\"160\"><rect x=\"0\" y=\"0\" width=\"640\" height=\"160\" fill=\"#f8fafc\"/><text x=\"20\" y=\"40\" font-family=\"sans-serif\" font-size=\"16\" font-weight=\"700\" fill=\"#0f172a\">TrackBoard Gantt — {}</text><text x=\"20\" y=\"88\" font-family=\"sans-serif\" font-size=\"13\" fill=\"#64748b\">No scheduled milestones yet.</text></svg>\n",
            xml_escape(title)
        );
        validate_well_formed_xml(&svg)?;
        return Ok(svg);
    }

    let mut parsed_spans: Vec<(i64, i64)> = Vec::with_capacity(milestones.len());
    let mut min_day = i64::MAX;
    let mut max_day = i64::MIN;

    for ms in milestones {
        let s = parse_ymd_to_days(&ms.start_date)?;
        let e = parse_ymd_to_days(&ms.end_date)?;
        if e < s {
            return Err(HeyHoError::InvalidFormat(format!(
                "milestone '{}' end_date ({}) precedes start_date ({})",
                ms.id, ms.end_date, ms.start_date
            )));
        }
        min_day = min_day.min(s);
        max_day = max_day.max(e);
        parsed_spans.push((s, e));
    }

    let today_day = match today_ymd {
        Some(t) => Some(parse_ymd_to_days(t)?),
        None => None,
    };
    if let Some(td) = today_day {
        min_day = min_day.min(td);
        max_day = max_day.max(td);
    }

    let total_days = (max_day - min_day + 1).max(1) as f64;
    let left_label_w = 230.0f64;
    let chart_w = 680.0f64;
    let right_pad = 36.0f64;
    let header_h = 74.0f64;
    let row_h = 44.0f64;
    let bottom_pad = 28.0f64;

    let width = (left_label_w + chart_w + right_pad) as usize;
    let height = (header_h + (milestones.len() as f64) * row_h + bottom_pad) as usize;

    let day_to_x =
        |day: i64| -> f64 { left_label_w + (((day - min_day) as f64) / total_days) * chart_w };

    let mut svg = String::with_capacity(4096);
    svg.push_str(&format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"{}\">\n",
        xml_escape(title)
    ));
    svg.push_str("  <defs>\n");
    svg.push_str("    <marker id=\"gantt-dep\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto\">\n");
    svg.push_str("      <path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#475569\"/>\n");
    svg.push_str("    </marker>\n");
    svg.push_str("  </defs>\n");
    svg.push_str("  <style>\n");
    svg.push_str("    text { font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }\n");
    svg.push_str("    .g-title { font-size: 17px; font-weight: 700; fill: #0f172a; }\n");
    svg.push_str("    .g-tick { font-size: 10px; fill: #475569; text-anchor: middle; }\n");
    svg.push_str("    .g-row-label { font-size: 12px; font-weight: 600; fill: #1e293b; }\n");
    svg.push_str("    .g-row-sub { font-size: 10px; fill: #64748b; }\n");
    svg.push_str("    .g-bar-text { font-size: 10px; font-weight: 600; fill: #0f172a; }\n");
    svg.push_str("  </style>\n");
    svg.push_str(&format!(
        "  <rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"#f8fafc\"/>\n"
    ));
    svg.push_str(&format!(
        "  <text x=\"20\" y=\"30\" class=\"g-title\">TrackBoard Gantt — {}</text>\n",
        xml_escape(title)
    ));

    // Date ticks (5 evenly spaced vertical grid lines)
    let tick_count = 5usize;
    let chart_bottom = header_h + (milestones.len() as f64) * row_h;
    for t in 0..=tick_count {
        let frac = (t as f64) / (tick_count as f64);
        let tick_day = min_day + ((max_day - min_day) as f64 * frac).round() as i64;
        let x = left_label_w + frac * chart_w;
        let (y, m, d) = civil_from_days(tick_day);
        svg.push_str(&format!(
            "  <line x1=\"{x:.1}\" y1=\"{header_h:.1}\" x2=\"{x:.1}\" y2=\"{chart_bottom:.1}\" stroke=\"#e2e8f0\" stroke-width=\"1\"/>\n"
        ));
        svg.push_str(&format!(
            "  <text x=\"{x:.1}\" y=\"{:.1}\" class=\"g-tick\">{y:04}-{m:02}-{d:02}</text>\n",
            header_h - 10.0
        ));
    }

    let palette = [
        "#2563eb", "#0d9488", "#7c3aed", "#d97706", "#059669", "#dc2626",
    ];
    let mut bar_geom: BTreeMap<&str, (f64, f64, f64)> = BTreeMap::new();

    for (idx, (ms, &(s_day, e_day))) in milestones.iter().zip(parsed_spans.iter()).enumerate() {
        let y = header_h + (idx as f64) * row_h;
        let row_bg = if idx % 2 == 0 { "#ffffff" } else { "#f1f5f9" };
        svg.push_str(&format!(
            "  <rect x=\"12\" y=\"{y:.1}\" width=\"{}\" height=\"{:.1}\" fill=\"{row_bg}\"/>\n",
            width - 24,
            row_h
        ));
        svg.push_str(&format!(
            "  <text x=\"20\" y=\"{:.1}\" class=\"g-row-label\">{}</text>\n",
            y + 18.0,
            xml_escape(&truncate_str(&ms.title, 26))
        ));
        let sub = match &ms.assignee {
            Some(a) if !a.is_empty() => format!("{} · @{a}", ms.category),
            _ => ms.category.clone(),
        };
        svg.push_str(&format!(
            "  <text x=\"20\" y=\"{:.1}\" class=\"g-row-sub\">{}</text>\n",
            y + 34.0,
            xml_escape(&truncate_str(&sub, 30))
        ));

        let x_start = day_to_x(s_day);
        let x_end = day_to_x(e_day + 1);
        let bar_w = (x_end - x_start).max(10.0);
        let bar_y = y + 10.0;
        let bar_h = 22.0;
        let color = palette[idx % palette.len()];
        let pct = ms.progress_pct.min(100);
        let prog_w = bar_w * (f64::from(pct) / 100.0);

        svg.push_str(&format!(
            "  <rect x=\"{x_start:.1}\" y=\"{bar_y:.1}\" width=\"{bar_w:.1}\" height=\"{bar_h:.1}\" rx=\"4\" fill=\"{color}\" opacity=\"0.28\" stroke=\"{color}\" stroke-width=\"1.2\"/>\n"
        ));
        if prog_w > 0.5 {
            svg.push_str(&format!(
                "  <rect x=\"{x_start:.1}\" y=\"{bar_y:.1}\" width=\"{prog_w:.1}\" height=\"{bar_h:.1}\" rx=\"4\" fill=\"{color}\" opacity=\"0.88\"/>\n"
            ));
        }
        svg.push_str(&format!(
            "  <text x=\"{:.1}\" y=\"{:.1}\" class=\"g-bar-text\">{pct}%</text>\n",
            x_start + bar_w + 6.0,
            bar_y + 15.0
        ));

        bar_geom.insert(
            ms.id.as_str(),
            (x_start, x_start + bar_w, bar_y + bar_h / 2.0),
        );
    }

    // Dependency arrows
    for ms in milestones {
        if let Some(&(dst_x, _, dst_y)) = bar_geom.get(ms.id.as_str()) {
            for dep_id in &ms.depends_on {
                if let Some(&(_, src_end_x, src_y)) = bar_geom.get(dep_id.as_str()) {
                    let mid_x = (src_end_x + dst_x) / 2.0;
                    svg.push_str(&format!(
                        "  <path d=\"M {src_end_x:.1} {src_y:.1} L {mid_x:.1} {src_y:.1} L {mid_x:.1} {dst_y:.1} L {dst_x:.1} {dst_y:.1}\" fill=\"none\" stroke=\"#475569\" stroke-width=\"1.2\" marker-end=\"url(#gantt-dep)\"/>\n"
                    ));
                }
            }
        }
    }

    // Today marker line
    if let Some(td) = today_day {
        let tx = day_to_x(td);
        svg.push_str(&format!(
            "  <line x1=\"{tx:.1}\" y1=\"{:.1}\" x2=\"{tx:.1}\" y2=\"{chart_bottom:.1}\" stroke=\"#dc2626\" stroke-width=\"2\" stroke-dasharray=\"5,4\"/>\n",
            header_h - 4.0
        ));
        if let Some(t_str) = today_ymd {
            svg.push_str(&format!(
                "  <text x=\"{:.1}\" y=\"{:.1}\" font-size=\"10\" font-weight=\"700\" fill=\"#dc2626\">Today ({})</text>\n",
                (tx + 4.0).min((width as f64) - 96.0),
                header_h + 10.0,
                xml_escape(t_str)
            ));
        }
    }

    svg.push_str("</svg>\n");
    validate_well_formed_xml(&svg)?;
    Ok(svg)
}

fn column_wip_warning(col: &KanbanColumn) -> Option<WipWarning> {
    let limit = col.wip_limit?;
    if col.cards.len() > limit {
        Some(WipWarning {
            column_id: col.id.clone(),
            column_title: col.title.clone(),
            current_count: col.cards.len(),
            wip_limit: limit,
            message: format!(
                "Column '{}' has {} cards, exceeding WIP limit of {}.",
                col.title,
                col.cards.len(),
                limit
            ),
        })
    } else {
        None
    }
}

fn parse_column_heading(heading: &str, seq: usize) -> (String, String, Option<usize>) {
    let mut title_parts = Vec::new();
    let mut col_id: Option<String> = None;
    let mut wip_limit: Option<usize> = None;

    for tok in heading.split_whitespace() {
        if let Some(inner) = tok.strip_prefix("[col:").and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                col_id = Some(inner.to_string());
            }
        } else if let Some(inner) = tok.strip_prefix("[wip:").and_then(|s| s.strip_suffix(']')) {
            wip_limit = inner.parse::<usize>().ok();
        } else {
            title_parts.push(tok);
        }
    }
    let title = title_parts.join(" ");
    let id = col_id.unwrap_or_else(|| {
        let slug: String = title
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        if slug.is_empty() {
            format!("col_{seq}")
        } else {
            slug
        }
    });
    (title, id, wip_limit)
}

fn parse_markdown_card(rest: &str, completed: bool, seq: usize) -> KanbanCard {
    let mut id: Option<String> = None;
    let mut priority = CardPriority::Medium;
    let mut assignee: Option<String> = None;
    let mut start_date: Option<String> = None;
    let mut due_date: Option<String> = None;
    let mut progress_pct = 0u8;
    let mut tags = Vec::new();
    let mut title_words = Vec::new();

    for tok in rest.split_whitespace() {
        if let Some(v) = tok.strip_prefix("[id:").and_then(|s| s.strip_suffix(']')) {
            id = Some(v.to_string());
        } else if let Some(v) = tok.strip_prefix("[P:").and_then(|s| s.strip_suffix(']')) {
            priority = CardPriority::parse(v);
        } else if let Some(v) = tok
            .strip_prefix("[start:")
            .and_then(|s| s.strip_suffix(']'))
        {
            start_date = Some(v.to_string());
        } else if let Some(v) = tok.strip_prefix("[due:").and_then(|s| s.strip_suffix(']')) {
            due_date = Some(v.to_string());
        } else if let Some(v) = tok
            .strip_prefix("[progress:")
            .and_then(|s| s.strip_suffix("%]"))
        {
            progress_pct = v.parse::<u8>().unwrap_or(0).min(100);
        } else if let Some(v) = tok.strip_prefix("(@").and_then(|s| s.strip_suffix(')')) {
            if !v.is_empty() {
                assignee = Some(v.to_string());
            }
        } else if let Some(v) = tok.strip_prefix('#') {
            if !v.is_empty() {
                tags.push(v.to_string());
            }
        } else {
            title_words.push(tok);
        }
    }

    KanbanCard {
        id: id.unwrap_or_else(|| format!("card_{seq}")),
        title: title_words.join(" "),
        description: String::new(),
        priority,
        tags,
        assignee,
        start_date,
        due_date,
        progress_pct,
        completed,
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        out.push('…');
        out
    }
}

fn get_str(val: &JsonValue, key: &str) -> String {
    val.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string()
}

fn json_to_str_vec(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn kanban_wip_warnings_move_card_markdown_and_json_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("heyho_trackboard_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let mut board = KanbanBoard::new("Dissertation Sprint");
        board.add_column("todo", "To Do", Some(5));
        board.add_column("wip", "In Progress", Some(1));
        board.add_column("done", "Done", None);

        assert!(board
            .add_card(
                "todo",
                KanbanCard {
                    id: "c1".into(),
                    title: "Benchmark caller consensus".into(),
                    description: "Validate precision-recall curves.".into(),
                    priority: CardPriority::High,
                    tags: vec!["methods".into(), "benchmark".into()],
                    assignee: Some("yonatan".into()),
                    start_date: Some("2026-06-01".into()),
                    due_date: Some("2026-06-15".into()),
                    progress_pct: 40,
                    completed: false,
                },
            )
            .unwrap()
            .is_none());

        assert!(board
            .add_card(
                "wip",
                KanbanCard {
                    id: "c2".into(),
                    title: "Finalize literature tables".into(),
                    description: String::new(),
                    priority: CardPriority::Critical,
                    tags: vec!["ch2".into()],
                    assignee: Some("yonatan".into()),
                    start_date: Some("2026-05-20".into()),
                    due_date: Some("2026-06-05".into()),
                    progress_pct: 80,
                    completed: false,
                },
            )
            .unwrap()
            .is_none());

        // Moving c1 into "wip" (limit 1) triggers WIP warning!
        let warn = board.move_card("c1", "wip", Some(0)).unwrap().unwrap();
        assert_eq!(warn.column_id, "wip");
        assert_eq!(warn.current_count, 2);
        assert_eq!(warn.wip_limit, 1);
        assert_eq!(board.wip_warnings().len(), 1);
        assert_eq!(board.columns[1].cards[0].id, "c1");

        // Overdue detection as of 2026-06-10 catches c2 (due 2026-06-05)
        let overdue = board.overdue_cards("2026-06-10").unwrap();
        assert_eq!(overdue.len(), 1);
        assert_eq!(overdue[0].1.id, "c2");
        assert_eq!(overdue[0].2.days_remaining, -5);

        // Markdown roundtrip
        let md_path = dir.join("board.md");
        board.save_markdown(&md_path).unwrap();
        let loaded_md = KanbanBoard::load_markdown(&md_path).unwrap();
        assert_eq!(loaded_md.title, board.title);
        assert_eq!(loaded_md.columns, board.columns);

        // JSON roundtrip
        let json_path = dir.join("board.json");
        board.save_json(&json_path).unwrap();
        let loaded_json = KanbanBoard::load_json(&json_path).unwrap();
        assert_eq!(loaded_json, board);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gantt_svg_and_deadline_countdown_accuracy() {
        let milestones = vec![
            GanttMilestone {
                id: "m1".into(),
                title: "Objective 1 Benchmarking".into(),
                start_date: "2026-07-01".into(),
                end_date: "2026-07-20".into(),
                progress_pct: 100,
                category: "Research".into(),
                assignee: Some("lead".into()),
                depends_on: Vec::new(),
            },
            GanttMilestone {
                id: "m2".into(),
                title: "Objective 2 ML Calibration".into(),
                start_date: "2026-07-21".into(),
                end_date: "2026-08-15".into(),
                progress_pct: 55,
                category: "ML".into(),
                assignee: Some("lead".into()),
                depends_on: vec!["m1".into()],
            },
        ];

        let svg = render_gantt_svg("PhD Roadmap", &milestones, Some("2026-08-01")).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("Objective 1 Benchmarking"));
        assert!(svg.contains("Today (2026-08-01)"));
        assert!(svg.contains("marker-end=\"url(#gantt-dep)\""));

        // Inverted milestone range rejected
        let bad = vec![GanttMilestone {
            id: "bad".into(),
            title: "Impossible".into(),
            start_date: "2026-09-10".into(),
            end_date: "2026-09-01".into(),
            progress_pct: 0,
            category: "Err".into(),
            assignee: None,
            depends_on: Vec::new(),
        }];
        assert!(render_gantt_svg("Bad", &bad, None).is_err());

        // Countdown calculator across leap year & urgencies
        let cd_due = calculate_deadline_countdown("2027-03-01", "2027-03-01").unwrap();
        assert!(cd_due.is_due_today);
        assert_eq!(cd_due.urgency, DeadlineUrgency::DueToday);

        let cd_crit = calculate_deadline_countdown("2027-03-01", "2027-03-03").unwrap();
        assert_eq!(cd_crit.days_remaining, 2);
        assert_eq!(cd_crit.urgency, DeadlineUrgency::Critical);

        let cd_over = calculate_deadline_countdown("2027-03-10", "2027-03-07").unwrap();
        assert!(cd_over.is_overdue);
        assert_eq!(cd_over.days_remaining, -3);
        assert_eq!(cd_over.urgency, DeadlineUrgency::Overdue);
        assert!(cd_over.summary.contains("Overdue by 3 days"));

        // Leap day 2028-02-28 -> 2028-03-01 is 2 days
        assert_eq!(days_between_dates("2028-02-28", "2028-03-01").unwrap(), 2);

        // Empty milestones still render valid XML SVG
        let empty_svg = render_gantt_svg("Empty <Board> & Co", &[], None).unwrap();
        assert!(empty_svg.contains("No scheduled milestones"));

        // Moving missing card or into missing column returns NotFound
        let mut board = KanbanBoard::new("Err Check");
        board.add_column("todo", "To Do", None);
        assert!(matches!(
            board.move_card("ghost", "todo", None),
            Err(HeyHoError::NotFound(_))
        ));
        assert!(matches!(
            board.move_card("ghost", "nope", None),
            Err(HeyHoError::NotFound(_))
        ));
    }
}
