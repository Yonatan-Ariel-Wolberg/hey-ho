//! **`FractalPlan`, `ArcBoard` & `ProsePulse`** — Narrative Design, Multi-Track Plotting & Readability Telemetry.
//!
//! - **Crate / Layer:** `heyho-core` (Narrative Architecture & Quantitative Stylometrics Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; guards all
//!   readability/pacing formulas against `0/0` `NaN`/`Inf` collapses on empty prose, escapes and
//!   validates every emitted SVG via `xml_escape` + `validate_well_formed_xml`, and refuses to
//!   overwrite existing `project.json` files during binder compilation.
//! - **Key Public APIs:** `FractalPlan` (`SnowflakeProject`), `ArcBoard` (`ArcTimeline`),
//!   `ProsePulse` (`ProsePulseReport`), `SnowflakeCharacter`, `SnowflakeCharacterBible`,
//!   `SnowflakeSceneRow`, `PlotTrack`, `ActMarker`, `BeatCard`, `WritingStreakTracker`,
//!   `analyze_prose_pulse`, `analyze_chapters_pulse`, `count_syllables`, `render_arcboard_svg`.
//!
//! Implements the 10-step `FractalPlan` narrative wizard, `ArcBoard` swimlane timelines with
//! continuity auditing and SVG export, and `ProsePulse` six-index readability, Goh-Barabasi
//! burstiness, passive/nominalisation density, chapter pacing, and writing-streak tracking.

#![forbid(unsafe_code)]

use crate::binder::{BinderProject, BinderSection};
use crate::error::{HeyHoError, Result};
use crate::fs_safe::atomic_write;
use crate::json::{parse_json, JsonValue};
use crate::xml::{validate_well_formed_xml, xml_escape};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Locked product alias for [`SnowflakeProject`].
pub type FractalPlan = SnowflakeProject;
/// Locked product alias for [`ArcTimeline`].
pub type ArcBoard = ArcTimeline;
/// Locked product alias for [`ProsePulseReport`].
pub type ProsePulse = ProsePulseReport;

// ===========================================================================
// 1. FractalPlan — 10-Step Iterative Narrative Design Wizard
// ===========================================================================

/// Step 3 character summary sheet in FractalPlan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnowflakeCharacter {
    pub id: String,
    pub name: String,
    pub storyline_summary: String,
    pub motivation: String,
    pub goal: String,
    pub conflict: String,
    pub epiphany: String,
}

/// Step 7 comprehensive character bible chart in FractalPlan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnowflakeCharacterBible {
    pub character_id: String,
    pub name: String,
    pub birth_date: String,
    pub physical_description: String,
    pub history: String,
    pub motivation: String,
    pub goal: String,
    pub conflict: String,
    pub epiphany: String,
    pub voice_notes: String,
    pub relationships: BTreeMap<String, String>,
}

/// Step 8 scene spreadsheet row in FractalPlan.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnowflakeSceneRow {
    pub id: String,
    pub chapter: usize,
    pub order: usize,
    pub pov_character: String,
    pub title: String,
    pub summary: String,
    pub conflict: String,
    pub estimated_pages: f64,
    pub word_target: Option<usize>,
    pub track_id: Option<String>,
}

/// Completion state of one step in the 10-step FractalPlan wizard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FractalStepStatus {
    pub step: u8,
    pub title: &'static str,
    pub completed: bool,
}

/// 10-step iterative narrative design project (**FractalPlan**).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnowflakeProject {
    pub title: String,
    pub author: String,
    /// Step 1: One-sentence premise / logline.
    pub one_sentence_premise: String,
    /// Step 2: One-paragraph pitch (setup, 3 major disasters, ending).
    pub one_paragraph_pitch: String,
    /// Step 3: Core character summary sheets.
    pub character_sheets: Vec<SnowflakeCharacter>,
    /// Step 4: One-page synopsis expanding Step 2.
    pub one_page_synopsis: String,
    /// Step 5: Character-POV synopses keyed by character ID or name.
    pub character_synopses: BTreeMap<String, String>,
    /// Step 6: Four-page synopsis expanding Step 4.
    pub four_page_synopsis: String,
    /// Step 7: Full character bible profiles.
    pub character_bible: Vec<SnowflakeCharacterBible>,
    /// Step 8: Ordered scene spreadsheet.
    pub scene_spreadsheet: Vec<SnowflakeSceneRow>,
    /// Step 9: Expanded narrative drafts keyed by scene ID.
    pub scene_drafts: BTreeMap<String, String>,
}

impl SnowflakeProject {
    /// Creates a new empty FractalPlan project.
    #[must_use]
    pub fn new(title: impl Into<String>, author: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            author: author.into(),
            ..Self::default()
        }
    }

    /// Evaluates completion across all 10 FractalPlan steps.
    #[must_use]
    pub fn step_statuses(&self) -> Vec<FractalStepStatus> {
        let has_all_drafts = !self.scene_spreadsheet.is_empty()
            && self.scene_spreadsheet.iter().all(|s| {
                self.scene_drafts
                    .get(&s.id)
                    .map(|d| !d.trim().is_empty())
                    .unwrap_or(false)
            });
        vec![
            FractalStepStatus {
                step: 1,
                title: "One-Sentence Premise",
                completed: !self.one_sentence_premise.trim().is_empty(),
            },
            FractalStepStatus {
                step: 2,
                title: "One-Paragraph Pitch",
                completed: !self.one_paragraph_pitch.trim().is_empty(),
            },
            FractalStepStatus {
                step: 3,
                title: "Character Summary Sheets",
                completed: !self.character_sheets.is_empty(),
            },
            FractalStepStatus {
                step: 4,
                title: "One-Page Synopsis",
                completed: !self.one_page_synopsis.trim().is_empty(),
            },
            FractalStepStatus {
                step: 5,
                title: "Character POV Synopses",
                completed: !self.character_synopses.is_empty(),
            },
            FractalStepStatus {
                step: 6,
                title: "Four-Page Synopsis",
                completed: !self.four_page_synopsis.trim().is_empty(),
            },
            FractalStepStatus {
                step: 7,
                title: "Full Character Bible",
                completed: !self.character_bible.is_empty(),
            },
            FractalStepStatus {
                step: 8,
                title: "Scene Spreadsheet",
                completed: !self.scene_spreadsheet.is_empty(),
            },
            FractalStepStatus {
                step: 9,
                title: "Scene Narrative Drafts",
                completed: !self.scene_drafts.is_empty(),
            },
            FractalStepStatus {
                step: 10,
                title: "Compile Manuscript / Binder",
                completed: has_all_drafts,
            },
        ]
    }

    /// Returns the count of completed steps (`0..=10`).
    #[must_use]
    pub fn completed_steps(&self) -> usize {
        self.step_statuses().iter().filter(|s| s.completed).count()
    }

    /// Step 10a: Compiles ordered scenes and narrative drafts into a single Markdown manuscript.
    #[must_use]
    pub fn compile_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.title));
        if !self.author.is_empty() {
            out.push_str(&format!("*By {}*\n\n", self.author));
        }
        if !self.one_sentence_premise.trim().is_empty() {
            out.push_str(&format!("> {}\n\n", self.one_sentence_premise.trim()));
        }

        let mut rows: Vec<&SnowflakeSceneRow> = self.scene_spreadsheet.iter().collect();
        rows.sort_by_key(|r| (r.chapter, r.order));

        let mut current_chapter: Option<usize> = None;
        for row in rows {
            if current_chapter != Some(row.chapter) {
                out.push_str(&format!("## Chapter {}\n\n", row.chapter));
                current_chapter = Some(row.chapter);
            }
            let heading = if row.title.trim().is_empty() {
                row.id.as_str()
            } else {
                row.title.as_str()
            };
            out.push_str(&format!("### {heading}\n\n"));
            if let Some(draft) = self
                .scene_drafts
                .get(&row.id)
                .filter(|d| !d.trim().is_empty())
            {
                out.push_str(draft.trim());
                out.push_str("\n\n");
            } else if !row.summary.trim().is_empty() {
                out.push_str(&format!(
                    "*[Scene outline — POV: {}]* {}\n\n",
                    row.pov_character,
                    row.summary.trim()
                ));
            }
        }
        out
    }

    /// Step 10b: Compiles this FractalPlan project into a persistent [`BinderProject`] directory
    /// with Draft scenes and Research planning documents (premise, synopses, character bible).
    /// Refuses to overwrite an existing `project.json` at `root`.
    pub fn compile_to_binder(&self, root: &Path) -> Result<BinderProject> {
        if root.join("project.json").exists() {
            return Err(HeyHoError::InvalidFormat(format!(
                "binder project already exists at {}",
                root.display()
            )));
        }
        fs::create_dir_all(root.join("draft"))?;
        fs::create_dir_all(root.join("research"))?;
        fs::create_dir_all(root.join("trash"))?;
        fs::create_dir_all(root.join(".heyho/snapshots"))?;
        fs::create_dir_all(root.join(".heyho/journal"))?;

        let total_target: usize = self
            .scene_spreadsheet
            .iter()
            .filter_map(|s| s.word_target)
            .sum();

        let mut binder = BinderProject {
            root: root.to_path_buf(),
            title: self.title.clone(),
            author: self.author.clone(),
            word_target: if total_target > 0 {
                Some(total_target)
            } else {
                Some(50_000)
            },
            items: Vec::new(),
        };

        let mut rows: Vec<&SnowflakeSceneRow> = self.scene_spreadsheet.iter().collect();
        rows.sort_by_key(|r| (r.chapter, r.order));

        for (idx, row) in rows.iter().enumerate() {
            let item_id = if row.id.trim().is_empty() {
                format!("ch{:02}_sc{:02}", row.chapter, idx + 1)
            } else {
                row.id.clone()
            };
            let title = if row.title.trim().is_empty() {
                format!("Chapter {} Scene {}", row.chapter, row.order)
            } else {
                format!("Ch.{} — {}", row.chapter, row.title)
            };
            let body = self
                .scene_drafts
                .get(&row.id)
                .filter(|d| !d.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| format!("# {title}\n\n{}\n", row.summary));
            let mut tags = vec![format!("chapter-{}", row.chapter)];
            if !row.pov_character.trim().is_empty() {
                tags.push(format!(
                    "pov-{}",
                    row.pov_character.trim().to_ascii_lowercase()
                ));
            }
            binder.add_item(
                &item_id,
                &title,
                BinderSection::Draft,
                &body,
                tags,
                row.word_target,
            )?;
            if let Some(last) = binder.items.last_mut() {
                last.synopsis = row.summary.clone();
                if !row.conflict.is_empty() {
                    last.metadata
                        .insert("conflict".into(), row.conflict.clone());
                }
            }
        }

        // Research artifacts: Premise/Synopses and Character Bible
        let synopsis_doc = format!(
            "# FractalPlan Blueprint: {}\n\n## Premise\n\n{}\n\n## One-Paragraph Pitch\n\n{}\n\n## One-Page Synopsis\n\n{}\n\n## Four-Page Synopsis\n\n{}\n",
            self.title,
            self.one_sentence_premise,
            self.one_paragraph_pitch,
            self.one_page_synopsis,
            self.four_page_synopsis
        );
        binder.add_item(
            "fractal_synopses",
            "FractalPlan Synopses",
            BinderSection::Research,
            &synopsis_doc,
            vec!["fractalplan".into(), "synopsis".into()],
            None,
        )?;

        if !self.character_bible.is_empty() || !self.character_sheets.is_empty() {
            let mut bible_doc = String::from("# Character Bible\n\n");
            for ch in &self.character_sheets {
                bible_doc.push_str(&format!(
                    "## {} (Summary)\n- **Motivation:** {}\n- **Goal:** {}\n- **Conflict:** {}\n- **Epiphany:** {}\n\n{}\n\n",
                    ch.name, ch.motivation, ch.goal, ch.conflict, ch.epiphany, ch.storyline_summary
                ));
            }
            for b in &self.character_bible {
                bible_doc.push_str(&format!(
                    "## {} (Full Profile)\n- **Birth:** {}\n- **Appearance:** {}\n- **Voice:** {}\n\n{}\n\n",
                    b.name, b.birth_date, b.physical_description, b.voice_notes, b.history
                ));
            }
            binder.add_item(
                "fractal_characters",
                "Character Bible",
                BinderSection::Research,
                &bible_doc,
                vec!["fractalplan".into(), "characters".into()],
                None,
            )?;
        }

        binder.save()?;
        Ok(binder)
    }

    /// Serializes this FractalPlan project to a [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-fractalplan-v1".into()),
        );
        root.insert("title".into(), JsonValue::String(self.title.clone()));
        root.insert("author".into(), JsonValue::String(self.author.clone()));
        root.insert(
            "one_sentence_premise".into(),
            JsonValue::String(self.one_sentence_premise.clone()),
        );
        root.insert(
            "one_paragraph_pitch".into(),
            JsonValue::String(self.one_paragraph_pitch.clone()),
        );
        root.insert(
            "character_sheets".into(),
            JsonValue::Array(
                self.character_sheets
                    .iter()
                    .map(|c| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(c.id.clone()));
                        m.insert("name".into(), JsonValue::String(c.name.clone()));
                        m.insert(
                            "storyline_summary".into(),
                            JsonValue::String(c.storyline_summary.clone()),
                        );
                        m.insert("motivation".into(), JsonValue::String(c.motivation.clone()));
                        m.insert("goal".into(), JsonValue::String(c.goal.clone()));
                        m.insert("conflict".into(), JsonValue::String(c.conflict.clone()));
                        m.insert("epiphany".into(), JsonValue::String(c.epiphany.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert(
            "one_page_synopsis".into(),
            JsonValue::String(self.one_page_synopsis.clone()),
        );
        root.insert(
            "character_synopses".into(),
            str_map_to_json(&self.character_synopses),
        );
        root.insert(
            "four_page_synopsis".into(),
            JsonValue::String(self.four_page_synopsis.clone()),
        );
        root.insert(
            "character_bible".into(),
            JsonValue::Array(
                self.character_bible
                    .iter()
                    .map(|b| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "character_id".into(),
                            JsonValue::String(b.character_id.clone()),
                        );
                        m.insert("name".into(), JsonValue::String(b.name.clone()));
                        m.insert("birth_date".into(), JsonValue::String(b.birth_date.clone()));
                        m.insert(
                            "physical_description".into(),
                            JsonValue::String(b.physical_description.clone()),
                        );
                        m.insert("history".into(), JsonValue::String(b.history.clone()));
                        m.insert("motivation".into(), JsonValue::String(b.motivation.clone()));
                        m.insert("goal".into(), JsonValue::String(b.goal.clone()));
                        m.insert("conflict".into(), JsonValue::String(b.conflict.clone()));
                        m.insert("epiphany".into(), JsonValue::String(b.epiphany.clone()));
                        m.insert(
                            "voice_notes".into(),
                            JsonValue::String(b.voice_notes.clone()),
                        );
                        m.insert("relationships".into(), str_map_to_json(&b.relationships));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert(
            "scene_spreadsheet".into(),
            JsonValue::Array(
                self.scene_spreadsheet
                    .iter()
                    .map(|s| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(s.id.clone()));
                        m.insert("chapter".into(), JsonValue::Number(s.chapter as f64));
                        m.insert("order".into(), JsonValue::Number(s.order as f64));
                        m.insert(
                            "pov_character".into(),
                            JsonValue::String(s.pov_character.clone()),
                        );
                        m.insert("title".into(), JsonValue::String(s.title.clone()));
                        m.insert("summary".into(), JsonValue::String(s.summary.clone()));
                        m.insert("conflict".into(), JsonValue::String(s.conflict.clone()));
                        m.insert(
                            "estimated_pages".into(),
                            JsonValue::Number(s.estimated_pages),
                        );
                        if let Some(wt) = s.word_target {
                            m.insert("word_target".into(), JsonValue::Number(wt as f64));
                        }
                        if let Some(ref tid) = s.track_id {
                            m.insert("track_id".into(), JsonValue::String(tid.clone()));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert("scene_drafts".into(), str_map_to_json(&self.scene_drafts));
        JsonValue::Object(root)
    }

    /// Parses a [`SnowflakeProject`] from a [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "FractalPlan JSON root must be an object".into(),
            ));
        }
        let mut p = Self {
            title: get_str(val, "title"),
            author: get_str(val, "author"),
            one_sentence_premise: get_str(val, "one_sentence_premise"),
            one_paragraph_pitch: get_str(val, "one_paragraph_pitch"),
            one_page_synopsis: get_str(val, "one_page_synopsis"),
            character_synopses: json_to_str_map(val.get("character_synopses")),
            four_page_synopsis: get_str(val, "four_page_synopsis"),
            scene_drafts: json_to_str_map(val.get("scene_drafts")),
            ..Self::default()
        };

        if let Some(arr) = val.get("character_sheets").and_then(JsonValue::as_array) {
            for c in arr {
                p.character_sheets.push(SnowflakeCharacter {
                    id: get_str(c, "id"),
                    name: get_str(c, "name"),
                    storyline_summary: get_str(c, "storyline_summary"),
                    motivation: get_str(c, "motivation"),
                    goal: get_str(c, "goal"),
                    conflict: get_str(c, "conflict"),
                    epiphany: get_str(c, "epiphany"),
                });
            }
        }
        if let Some(arr) = val.get("character_bible").and_then(JsonValue::as_array) {
            for b in arr {
                p.character_bible.push(SnowflakeCharacterBible {
                    character_id: get_str(b, "character_id"),
                    name: get_str(b, "name"),
                    birth_date: get_str(b, "birth_date"),
                    physical_description: get_str(b, "physical_description"),
                    history: get_str(b, "history"),
                    motivation: get_str(b, "motivation"),
                    goal: get_str(b, "goal"),
                    conflict: get_str(b, "conflict"),
                    epiphany: get_str(b, "epiphany"),
                    voice_notes: get_str(b, "voice_notes"),
                    relationships: json_to_str_map(b.get("relationships")),
                });
            }
        }
        if let Some(arr) = val.get("scene_spreadsheet").and_then(JsonValue::as_array) {
            for s in arr {
                p.scene_spreadsheet.push(SnowflakeSceneRow {
                    id: get_str(s, "id"),
                    chapter: s.get("chapter").and_then(JsonValue::as_u64).unwrap_or(1) as usize,
                    order: s.get("order").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                    pov_character: get_str(s, "pov_character"),
                    title: get_str(s, "title"),
                    summary: get_str(s, "summary"),
                    conflict: get_str(s, "conflict"),
                    estimated_pages: s
                        .get("estimated_pages")
                        .and_then(JsonValue::as_f64)
                        .unwrap_or(0.0),
                    word_target: s
                        .get("word_target")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n as usize),
                    track_id: s
                        .get("track_id")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                });
            }
        }
        Ok(p)
    }

    /// Atomically persists this FractalPlan project as pretty-printed JSON.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads a FractalPlan project from a JSON file on disk.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

// ===========================================================================
// 2. ArcBoard — Multi-Track Plot Timeline with Continuity Checks & SVG Export
// ===========================================================================

/// Horizontal character or subplot swimlane in **ArcBoard**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlotTrack {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub color: String,
    pub order: usize,
}

/// Vertical structural act span on the **ArcBoard** timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActMarker {
    pub id: String,
    pub label: String,
    pub start_slot: usize,
    pub end_slot: usize,
    pub color: String,
}

/// One narrative beat placed on a [`PlotTrack`] at a discrete timeline slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeatCard {
    pub id: String,
    pub track_id: String,
    pub slot: usize,
    pub title: String,
    pub summary: String,
    pub pov_character: Option<String>,
    pub characters: Vec<String>,
    pub location: Option<String>,
    pub act_id: Option<String>,
    pub tension: u8,
    pub tags: Vec<String>,
}

/// Continuity or structural inconsistency reported by [`ArcTimeline::check_continuity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineContinuityIssue {
    pub severity: String,
    pub kind: String,
    pub beat_ids: Vec<String>,
    pub message: String,
}

/// Multi-track plot timeline (**ArcBoard**).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArcTimeline {
    pub title: String,
    pub tracks: Vec<PlotTrack>,
    pub acts: Vec<ActMarker>,
    pub beats: Vec<BeatCard>,
}

impl ArcTimeline {
    /// Creates an empty ArcBoard timeline.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    /// Adds a swimlane track.
    pub fn add_track(&mut self, track: PlotTrack) {
        self.tracks.push(track);
        self.tracks.sort_by_key(|t| t.order);
    }

    /// Adds an act marker span.
    pub fn add_act(&mut self, act: ActMarker) {
        self.acts.push(act);
        self.acts.sort_by_key(|a| (a.start_slot, a.end_slot));
    }

    /// Adds a narrative beat card.
    pub fn add_beat(&mut self, beat: BeatCard) {
        self.beats.push(beat);
    }

    /// Moves a beat to a target track and slot, returning an error if the beat or track does not exist.
    pub fn reorder_beat(
        &mut self,
        beat_id: &str,
        new_track_id: &str,
        new_slot: usize,
    ) -> Result<()> {
        if !self.tracks.iter().any(|t| t.id == new_track_id) {
            return Err(HeyHoError::NotFound(format!(
                "plot track '{new_track_id}' not found"
            )));
        }
        let beat = self
            .beats
            .iter_mut()
            .find(|b| b.id == beat_id)
            .ok_or_else(|| HeyHoError::NotFound(format!("beat card '{beat_id}' not found")))?;
        beat.track_id = new_track_id.to_string();
        beat.slot = new_slot;
        Ok(())
    }

    /// Reorders a swimlane track to `new_order` and normalizes sequential indices `0..tracks.len()`.
    pub fn reorder_track(&mut self, track_id: &str, new_order: usize) -> Result<()> {
        let idx = self
            .tracks
            .iter()
            .position(|t| t.id == track_id)
            .ok_or_else(|| HeyHoError::NotFound(format!("plot track '{track_id}' not found")))?;
        let track = self.tracks.remove(idx);
        let insert_at = new_order.min(self.tracks.len());
        self.tracks.insert(insert_at, track);
        for (i, t) in self.tracks.iter_mut().enumerate() {
            t.order = i;
        }
        Ok(())
    }

    /// Returns all beats on `track_id`, ordered by `(slot, id)`.
    #[must_use]
    pub fn beats_in_track(&self, track_id: &str) -> Vec<&BeatCard> {
        let mut list: Vec<&BeatCard> = self
            .beats
            .iter()
            .filter(|b| b.track_id == track_id)
            .collect();
        list.sort_by(|a, b| a.slot.cmp(&b.slot).then_with(|| a.id.cmp(&b.id)));
        list
    }

    /// Runs automated conflict and continuity checks across tracks, acts, and simultaneous scenes.
    #[must_use]
    pub fn check_continuity(&self) -> Vec<TimelineContinuityIssue> {
        let mut issues = Vec::new();
        let track_ids: BTreeSet<&str> = self.tracks.iter().map(|t| t.id.as_str()).collect();
        let act_map: BTreeMap<&str, &ActMarker> =
            self.acts.iter().map(|a| (a.id.as_str(), a)).collect();

        // 1. Duplicate beat IDs & orphan track / act references
        let mut seen_beat_ids = BTreeSet::new();
        for beat in &self.beats {
            if !seen_beat_ids.insert(beat.id.as_str()) {
                issues.push(TimelineContinuityIssue {
                    severity: "error".into(),
                    kind: "duplicate_beat_id".into(),
                    beat_ids: vec![beat.id.clone()],
                    message: format!("Duplicate beat ID '{}' detected on ArcBoard.", beat.id),
                });
            }
            if !track_ids.contains(beat.track_id.as_str()) {
                issues.push(TimelineContinuityIssue {
                    severity: "error".into(),
                    kind: "orphan_track_reference".into(),
                    beat_ids: vec![beat.id.clone()],
                    message: format!(
                        "Beat '{}' references non-existent track '{}'.",
                        beat.id, beat.track_id
                    ),
                });
            }
            if let Some(ref act_id) = beat.act_id {
                match act_map.get(act_id.as_str()) {
                    None => issues.push(TimelineContinuityIssue {
                        severity: "error".into(),
                        kind: "orphan_act_reference".into(),
                        beat_ids: vec![beat.id.clone()],
                        message: format!(
                            "Beat '{}' references non-existent act marker '{}'.",
                            beat.id, act_id
                        ),
                    }),
                    Some(act) if beat.slot < act.start_slot || beat.slot > act.end_slot => {
                        issues.push(TimelineContinuityIssue {
                            severity: "warning".into(),
                            kind: "beat_outside_act_bounds".into(),
                            beat_ids: vec![beat.id.clone()],
                            message: format!(
                                "Beat '{}' sits at slot {} outside act '{}' range {}..={}.",
                                beat.id, beat.slot, act.label, act.start_slot, act.end_slot
                            ),
                        });
                    }
                    _ => {}
                }
            }
        }

        // 2. Inverted or overlapping act markers
        let mut sorted_acts: Vec<&ActMarker> = self.acts.iter().collect();
        sorted_acts.sort_by_key(|a| (a.start_slot, a.end_slot));
        for act in &sorted_acts {
            if act.start_slot > act.end_slot {
                issues.push(TimelineContinuityIssue {
                    severity: "error".into(),
                    kind: "inverted_act_range".into(),
                    beat_ids: Vec::new(),
                    message: format!(
                        "Act '{}' has inverted slot range ({} > {}).",
                        act.label, act.start_slot, act.end_slot
                    ),
                });
            }
        }
        for pair in sorted_acts.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a.start_slot <= a.end_slot
                && b.start_slot <= b.end_slot
                && b.start_slot <= a.end_slot
            {
                issues.push(TimelineContinuityIssue {
                    severity: "warning".into(),
                    kind: "overlapping_acts".into(),
                    beat_ids: Vec::new(),
                    message: format!(
                        "Acts '{}' ({}..={}) and '{}' ({}..={}) overlap.",
                        a.label, a.start_slot, a.end_slot, b.label, b.start_slot, b.end_slot
                    ),
                });
            }
        }

        // 3. Simultaneous character bilocation conflict (same slot, different locations)
        let mut slot_char_loc: BTreeMap<(usize, String), Vec<(String, String)>> = BTreeMap::new();
        for beat in &self.beats {
            let Some(loc) = beat.location.as_ref().filter(|l| !l.trim().is_empty()) else {
                continue;
            };
            let mut involved: BTreeSet<String> = beat
                .characters
                .iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect();
            if let Some(ref pov) = beat.pov_character {
                let norm = pov.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    involved.insert(norm);
                }
            }
            for ch in involved {
                slot_char_loc
                    .entry((beat.slot, ch))
                    .or_default()
                    .push((beat.id.clone(), loc.trim().to_string()));
            }
        }
        for ((slot, ch), entries) in slot_char_loc {
            let distinct_locs: BTreeSet<String> = entries
                .iter()
                .map(|(_, loc)| loc.to_ascii_lowercase())
                .collect();
            if distinct_locs.len() > 1 {
                let ids: Vec<String> = entries.iter().map(|(id, _)| id.clone()).collect();
                let loc_names: Vec<String> = entries.iter().map(|(_, l)| l.clone()).collect();
                issues.push(TimelineContinuityIssue {
                    severity: "error".into(),
                    kind: "character_bilocation_conflict".into(),
                    beat_ids: ids,
                    message: format!(
                        "Character '{ch}' appears simultaneously at slot {slot} in conflicting locations ({}).",
                        loc_names.join(" vs. ")
                    ),
                });
            }
        }

        issues
    }

    /// Renders a clean standalone SVG visual timeline with act bands, swimlanes, and beat cards.
    #[must_use]
    pub fn to_svg(&self) -> String {
        let mut tracks: Vec<&PlotTrack> = self.tracks.iter().collect();
        tracks.sort_by_key(|t| t.order);

        let max_beat_slot = self.beats.iter().map(|b| b.slot).max().unwrap_or(0);
        let max_act_slot = self.acts.iter().map(|a| a.end_slot).max().unwrap_or(0);
        let slot_count = max_beat_slot.max(max_act_slot).saturating_add(1).max(4);

        let left_margin = 180usize;
        let top_header = 82usize;
        let col_width = 180usize;
        let lane_height = 104usize;
        let padding = 24usize;
        let lane_count = tracks.len().max(1);

        let width = left_margin + slot_count * col_width + padding;
        let height = top_header + lane_count * lane_height + padding;

        let mut svg = String::with_capacity(4096);
        svg.push_str(&format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"{}\">\n",
            xml_escape(&self.title)
        ));
        svg.push_str("  <style>\n");
        svg.push_str(
            "    text { font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }\n",
        );
        svg.push_str("    .title { font-size: 18px; font-weight: 700; fill: #0f172a; }\n");
        svg.push_str("    .act-label { font-size: 12px; font-weight: 700; fill: #1e293b; }\n");
        svg.push_str("    .track-label { font-size: 13px; font-weight: 600; fill: #0f172a; }\n");
        svg.push_str("    .track-kind { font-size: 10px; fill: #64748b; }\n");
        svg.push_str("    .beat-title { font-size: 12px; font-weight: 600; fill: #0f172a; }\n");
        svg.push_str("    .beat-meta { font-size: 10px; fill: #475569; }\n");
        svg.push_str("  </style>\n");
        svg.push_str(&format!(
            "  <rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"#f8fafc\"/>\n"
        ));
        svg.push_str(&format!(
            "  <text x=\"20\" y=\"32\" class=\"title\">ArcBoard — {}</text>\n",
            xml_escape(&self.title)
        ));

        // Act bands
        for (idx, act) in self.acts.iter().enumerate() {
            if act.start_slot > act.end_slot {
                continue;
            }
            let x = left_margin + act.start_slot * col_width;
            let w = (act.end_slot - act.start_slot + 1) * col_width;
            let fill =
                sanitize_svg_color(&act.color, if idx % 2 == 0 { "#e2e8f0" } else { "#dbeafe" });
            svg.push_str(&format!(
                "  <rect x=\"{x}\" y=\"46\" width=\"{w}\" height=\"28\" rx=\"4\" fill=\"{fill}\" opacity=\"0.85\"/>\n"
            ));
            svg.push_str(&format!(
                "  <rect x=\"{x}\" y=\"{top_header}\" width=\"{w}\" height=\"{}\" fill=\"{fill}\" opacity=\"0.14\"/>\n",
                lane_count * lane_height
            ));
            svg.push_str(&format!(
                "  <text x=\"{}\" y=\"64\" class=\"act-label\">{}</text>\n",
                x + 10,
                xml_escape(&act.label)
            ));
        }

        // Swimlanes
        for (row_idx, track) in tracks.iter().enumerate() {
            let y = top_header + row_idx * lane_height;
            let bg = if row_idx % 2 == 0 {
                "#ffffff"
            } else {
                "#f1f5f9"
            };
            let accent = sanitize_svg_color(&track.color, "#2563eb");
            svg.push_str(&format!(
                "  <rect x=\"12\" y=\"{y}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{bg}\" stroke=\"#cbd5e1\" stroke-width=\"1\"/>\n",
                width - 24,
                lane_height - 8
            ));
            svg.push_str(&format!(
                "  <rect x=\"12\" y=\"{y}\" width=\"8\" height=\"{}\" rx=\"3\" fill=\"{accent}\"/>\n",
                lane_height - 8
            ));
            svg.push_str(&format!(
                "  <text x=\"28\" y=\"{}\" class=\"track-label\">{}</text>\n",
                y + 38,
                xml_escape(&truncate_label(&track.name, 18))
            ));
            svg.push_str(&format!(
                "  <text x=\"28\" y=\"{}\" class=\"track-kind\">{}</text>\n",
                y + 56,
                xml_escape(&track.kind)
            ));

            // Render beats in this lane
            for beat in self.beats_in_track(&track.id) {
                let bx = left_margin + beat.slot * col_width + 8;
                let by = y + 10;
                let bw = col_width - 16;
                let bh = lane_height - 28;
                let tension_pct = beat.tension.min(100);
                let tension_w = (bw.saturating_sub(16) * usize::from(tension_pct)) / 100;
                svg.push_str(&format!(
                    "  <g data-beat-id=\"{}\">\n",
                    xml_escape(&beat.id)
                ));
                svg.push_str(&format!(
                    "    <rect x=\"{bx}\" y=\"{by}\" width=\"{bw}\" height=\"{bh}\" rx=\"6\" fill=\"#ffffff\" stroke=\"{accent}\" stroke-width=\"1.5\"/>\n"
                ));
                svg.push_str(&format!(
                    "    <text x=\"{}\" y=\"{}\" class=\"beat-title\">{}</text>\n",
                    bx + 8,
                    by + 20,
                    xml_escape(&truncate_label(&beat.title, 20))
                ));
                let meta = match (&beat.pov_character, &beat.location) {
                    (Some(p), Some(l)) => format!("{p} @ {l}"),
                    (Some(p), None) => format!("POV: {p}"),
                    (None, Some(l)) => l.clone(),
                    (None, None) => format!("Slot {}", beat.slot),
                };
                svg.push_str(&format!(
                    "    <text x=\"{}\" y=\"{}\" class=\"beat-meta\">{}</text>\n",
                    bx + 8,
                    by + 38,
                    xml_escape(&truncate_label(&meta, 22))
                ));
                svg.push_str(&format!(
                    "    <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"6\" rx=\"3\" fill=\"#e2e8f0\"/>\n",
                    bx + 8,
                    by + bh - 14,
                    bw.saturating_sub(16)
                ));
                svg.push_str(&format!(
                    "    <rect x=\"{}\" y=\"{}\" width=\"{tension_w}\" height=\"6\" rx=\"3\" fill=\"{accent}\"/>\n",
                    bx + 8,
                    by + bh - 14
                ));
                svg.push_str("  </g>\n");
            }
        }

        svg.push_str("</svg>\n");
        svg
    }

    /// Serializes this ArcBoard timeline to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-arcboard-v1".into()),
        );
        root.insert("title".into(), JsonValue::String(self.title.clone()));
        root.insert(
            "tracks".into(),
            JsonValue::Array(
                self.tracks
                    .iter()
                    .map(|t| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(t.id.clone()));
                        m.insert("name".into(), JsonValue::String(t.name.clone()));
                        m.insert("kind".into(), JsonValue::String(t.kind.clone()));
                        m.insert("color".into(), JsonValue::String(t.color.clone()));
                        m.insert("order".into(), JsonValue::Number(t.order as f64));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert(
            "acts".into(),
            JsonValue::Array(
                self.acts
                    .iter()
                    .map(|a| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(a.id.clone()));
                        m.insert("label".into(), JsonValue::String(a.label.clone()));
                        m.insert("start_slot".into(), JsonValue::Number(a.start_slot as f64));
                        m.insert("end_slot".into(), JsonValue::Number(a.end_slot as f64));
                        m.insert("color".into(), JsonValue::String(a.color.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert(
            "beats".into(),
            JsonValue::Array(
                self.beats
                    .iter()
                    .map(|b| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(b.id.clone()));
                        m.insert("track_id".into(), JsonValue::String(b.track_id.clone()));
                        m.insert("slot".into(), JsonValue::Number(b.slot as f64));
                        m.insert("title".into(), JsonValue::String(b.title.clone()));
                        m.insert("summary".into(), JsonValue::String(b.summary.clone()));
                        if let Some(ref p) = b.pov_character {
                            m.insert("pov_character".into(), JsonValue::String(p.clone()));
                        }
                        m.insert("characters".into(), str_vec_to_json(&b.characters));
                        if let Some(ref l) = b.location {
                            m.insert("location".into(), JsonValue::String(l.clone()));
                        }
                        if let Some(ref a) = b.act_id {
                            m.insert("act_id".into(), JsonValue::String(a.clone()));
                        }
                        m.insert("tension".into(), JsonValue::Number(f64::from(b.tension)));
                        m.insert("tags".into(), str_vec_to_json(&b.tags));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }

    /// Parses an [`ArcTimeline`] from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "ArcBoard JSON root must be an object".into(),
            ));
        }
        let mut tl = Self::new(get_str(val, "title"));
        if let Some(arr) = val.get("tracks").and_then(JsonValue::as_array) {
            for t in arr {
                tl.tracks.push(PlotTrack {
                    id: get_str(t, "id"),
                    name: get_str(t, "name"),
                    kind: get_str(t, "kind"),
                    color: get_str(t, "color"),
                    order: t.get("order").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                });
            }
        }
        if let Some(arr) = val.get("acts").and_then(JsonValue::as_array) {
            for a in arr {
                tl.acts.push(ActMarker {
                    id: get_str(a, "id"),
                    label: get_str(a, "label"),
                    start_slot: a.get("start_slot").and_then(JsonValue::as_u64).unwrap_or(0)
                        as usize,
                    end_slot: a.get("end_slot").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                    color: get_str(a, "color"),
                });
            }
        }
        if let Some(arr) = val.get("beats").and_then(JsonValue::as_array) {
            for b in arr {
                tl.beats.push(BeatCard {
                    id: get_str(b, "id"),
                    track_id: get_str(b, "track_id"),
                    slot: b.get("slot").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                    title: get_str(b, "title"),
                    summary: get_str(b, "summary"),
                    pov_character: b
                        .get("pov_character")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    characters: json_to_str_vec(b.get("characters")),
                    location: b
                        .get("location")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    act_id: b
                        .get("act_id")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    tension: b
                        .get("tension")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n.min(100) as u8)
                        .unwrap_or(0),
                    tags: json_to_str_vec(b.get("tags")),
                });
            }
        }
        Ok(tl)
    }

    /// Atomically saves this ArcBoard timeline to disk as JSON.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads an ArcBoard timeline from disk.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

// ===========================================================================
// 3. ProsePulse — Offline Quantitative Readability, Pacing & Writing Streaks
// ===========================================================================

/// Sentence-length histogram buckets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SentenceLengthDistribution {
    pub short_1_to_10: usize,
    pub medium_11_to_20: usize,
    pub long_21_to_35: usize,
    pub wall_over_35: usize,
    pub min_words: usize,
    pub max_words: usize,
}

/// Repeated n-gram frequency item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NgramFrequency {
    pub ngram: String,
    pub n: usize,
    pub count: usize,
}

/// One chapter data point along the ProsePulse pacing curve.
#[derive(Clone, Debug, PartialEq)]
pub struct ChapterPacingPoint {
    pub chapter_title: String,
    pub word_count: usize,
    pub sentence_count: usize,
    pub mean_sentence_length: f64,
    pub dialogue_ratio: f64,
    pub action_pace_score: f64,
    pub flesch_reading_ease: f64,
}

/// Complete offline quantitative readability and pacing report (**ProsePulse**).
#[derive(Clone, Debug, PartialEq)]
pub struct ProsePulseReport {
    pub word_count: usize,
    pub sentence_count: usize,
    pub syllable_count: usize,
    pub polysyllable_count: usize,
    pub character_count: usize,
    pub flesch_reading_ease: f64,
    pub flesch_kincaid_grade: f64,
    pub gunning_fog: f64,
    pub smog_grade: f64,
    pub coleman_liau_index: f64,
    pub automated_readability_index: f64,
    pub mean_sentence_length: f64,
    pub median_sentence_length: f64,
    pub std_dev_sentence_length: f64,
    /// Goh-Barabási burstiness index `B = (sigma - mu) / (sigma + mu)` in `[-1.0, 1.0]`.
    pub burstiness: f64,
    pub sentence_distribution: SentenceLengthDistribution,
    pub passive_sentence_count: usize,
    pub passive_voice_density: f64,
    pub nominalisation_count: usize,
    pub nominalisation_per_1000_words: f64,
    pub top_repeated_ngrams: Vec<NgramFrequency>,
    pub pacing_curve: Vec<ChapterPacingPoint>,
}

/// Computes full **ProsePulse** readability, style, n-gram, and pacing diagnostics on `text`.
///
/// Automatically detects Markdown chapter headings (`# ` / `## `) to build [`ProsePulseReport::pacing_curve`];
/// if no headings are present, emits a single document-level pacing point.
#[must_use]
pub fn analyze_prose_pulse(text: &str) -> ProsePulseReport {
    let chapters = split_markdown_chapters(text);
    analyze_prose_pulse_core(text, &chapters)
}

/// Computes **ProsePulse** metrics across explicitly provided `(chapter_title, chapter_text)` pairs.
#[must_use]
pub fn analyze_chapters_pulse(chapters: &[(String, String)]) -> ProsePulseReport {
    let mut combined = String::new();
    for (idx, (_, body)) in chapters.iter().enumerate() {
        if idx > 0 {
            combined.push_str("\n\n");
        }
        combined.push_str(body);
    }
    analyze_prose_pulse_core(&combined, chapters)
}

fn analyze_prose_pulse_core(text: &str, chapters: &[(String, String)]) -> ProsePulseReport {
    let sentences = split_sentences(text);
    let mut all_words: Vec<String> = Vec::new();
    let mut sentence_lengths: Vec<usize> = Vec::with_capacity(sentences.len());
    let mut passive_sentence_count = 0usize;

    for sent in &sentences {
        let words = extract_words(sent);
        if words.is_empty() {
            continue;
        }
        if sentence_has_passive_voice(&words) {
            passive_sentence_count += 1;
        }
        sentence_lengths.push(words.len());
        all_words.extend(words);
    }

    let word_count = all_words.len();
    let sentence_count = sentence_lengths.len();

    let mut syllable_count = 0usize;
    let mut polysyllable_count = 0usize;
    let mut character_count = 0usize;
    let mut letter_count = 0usize;
    let mut nominalisation_count = 0usize;

    for w in &all_words {
        let syl = count_syllables(w);
        syllable_count += syl;
        if syl >= 3 {
            polysyllable_count += 1;
        }
        for ch in w.chars() {
            if ch.is_alphanumeric() {
                character_count += 1;
            }
            if ch.is_alphabetic() {
                letter_count += 1;
            }
        }
        if is_nominalisation(w) {
            nominalisation_count += 1;
        }
    }

    let (fre, fkg, fog, smog, cli, ari) = compute_readability_indices(
        word_count,
        sentence_count,
        syllable_count,
        polysyllable_count,
        character_count,
        letter_count,
    );

    let (mean_len, median_len, std_dev, burstiness, dist) =
        compute_sentence_stats(&sentence_lengths);

    let passive_voice_density = if sentence_count > 0 {
        passive_sentence_count as f64 / sentence_count as f64
    } else {
        0.0
    };
    let nominalisation_per_1000_words = if word_count > 0 {
        (nominalisation_count as f64 / word_count as f64) * 1000.0
    } else {
        0.0
    };

    let top_repeated_ngrams = compute_top_ngrams(&all_words, 15);
    let pacing_curve: Vec<ChapterPacingPoint> = chapters
        .iter()
        .map(|(title, body)| compute_chapter_pacing(title, body))
        .collect();

    ProsePulseReport {
        word_count,
        sentence_count,
        syllable_count,
        polysyllable_count,
        character_count,
        flesch_reading_ease: fre,
        flesch_kincaid_grade: fkg,
        gunning_fog: fog,
        smog_grade: smog,
        coleman_liau_index: cli,
        automated_readability_index: ari,
        mean_sentence_length: mean_len,
        median_sentence_length: median_len,
        std_dev_sentence_length: std_dev,
        burstiness,
        sentence_distribution: dist,
        passive_sentence_count,
        passive_voice_density,
        nominalisation_count,
        nominalisation_per_1000_words,
        top_repeated_ngrams,
        pacing_curve,
    }
}

fn compute_readability_indices(
    words: usize,
    sentences: usize,
    syllables: usize,
    polysyllables: usize,
    chars: usize,
    letters: usize,
) -> (f64, f64, f64, f64, f64, f64) {
    if words == 0 || sentences == 0 {
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    }
    let w = words as f64;
    let s = sentences as f64;
    let syl = syllables as f64;
    let poly = polysyllables as f64;
    let c = chars as f64;
    let l_chars = letters as f64;

    let asl = w / s;
    let asw = syl / w;

    let fre = 206.835 - 1.015 * asl - 84.6 * asw;
    let fkg = 0.39 * asl + 11.8 * asw - 15.59;
    let fog = 0.4 * (asl + 100.0 * (poly / w));
    let smog = 1.0430 * (poly * (30.0 / s)).sqrt() + 3.1291;
    let l_per_100 = (l_chars / w) * 100.0;
    let s_per_100 = (s / w) * 100.0;
    let cli = 0.0588 * l_per_100 - 0.296 * s_per_100 - 15.8;
    let ari = 4.71 * (c / w) + 0.5 * asl - 21.43;

    (fre, fkg, fog, smog, cli, ari)
}

fn compute_sentence_stats(lengths: &[usize]) -> (f64, f64, f64, f64, SentenceLengthDistribution) {
    if lengths.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, SentenceLengthDistribution::default());
    }
    let mut dist = SentenceLengthDistribution {
        min_words: usize::MAX,
        max_words: 0,
        ..SentenceLengthDistribution::default()
    };
    let mut sum = 0usize;
    for &len in lengths {
        sum += len;
        dist.min_words = dist.min_words.min(len);
        dist.max_words = dist.max_words.max(len);
        match len {
            0..=10 => dist.short_1_to_10 += 1,
            11..=20 => dist.medium_11_to_20 += 1,
            21..=35 => dist.long_21_to_35 += 1,
            _ => dist.wall_over_35 += 1,
        }
    }
    let n = lengths.len() as f64;
    let mean = sum as f64 / n;
    let variance = lengths
        .iter()
        .map(|&x| {
            let d = x as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let std_dev = variance.sqrt();
    // Goh-Barabasi burstiness parameter `B = (sigma - mu) / (sigma + mu) in [-1, 1]`:
    // values near -1 indicate uniform/monotonous cadence, 0 Poisson-like, >0 bursty variety.
    let burstiness = if std_dev + mean > 0.0 {
        (std_dev - mean) / (std_dev + mean)
    } else {
        0.0
    };

    let mut sorted = lengths.to_vec();
    sorted.sort_unstable();
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2] as f64
    } else {
        let mid = sorted.len() / 2;
        (sorted[mid - 1] + sorted[mid]) as f64 / 2.0
    };

    (mean, median, std_dev, burstiness, dist)
}

fn compute_chapter_pacing(title: &str, body: &str) -> ChapterPacingPoint {
    let sentences = split_sentences(body);
    let mut lengths = Vec::new();
    let mut words = Vec::new();
    for s in &sentences {
        let ws = extract_words(s);
        if !ws.is_empty() {
            lengths.push(ws.len());
            words.extend(ws);
        }
    }
    let word_count = words.len();
    let sentence_count = lengths.len();
    let syllables: usize = words.iter().map(|w| count_syllables(w)).sum();
    let (fre, _, _, _, _, _) =
        compute_readability_indices(word_count, sentence_count, syllables, 0, 0, 0);
    let (mean_len, _, _, burstiness, _) = compute_sentence_stats(&lengths);
    let dialogue_ratio = compute_dialogue_ratio(body);

    // Higher score = snappier pacing (shorter sentences, active dialogue, lively rhythm)
    let cadence_component = (100.0 - (mean_len - 8.0).max(0.0) * 3.0).clamp(0.0, 100.0);
    let dialogue_component = (dialogue_ratio * 100.0).clamp(0.0, 100.0);
    let rhythm_component = ((burstiness + 1.0) * 50.0).clamp(0.0, 100.0);
    let action_pace_score =
        (0.55 * cadence_component + 0.25 * dialogue_component + 0.20 * rhythm_component)
            .clamp(0.0, 100.0);

    ChapterPacingPoint {
        chapter_title: title.to_string(),
        word_count,
        sentence_count,
        mean_sentence_length: mean_len,
        dialogue_ratio,
        action_pace_score,
        flesch_reading_ease: fre,
    }
}

fn compute_dialogue_ratio(text: &str) -> f64 {
    let mut total_alpha = 0usize;
    let mut quoted_alpha = 0usize;
    let mut in_quote = false;
    for ch in text.chars() {
        if matches!(ch, '"' | '\u{201C}') {
            in_quote = !in_quote;
            continue;
        }
        if ch == '\u{201D}' {
            in_quote = false;
            continue;
        }
        if ch.is_alphabetic() {
            total_alpha += 1;
            if in_quote {
                quoted_alpha += 1;
            }
        }
    }
    if total_alpha == 0 {
        0.0
    } else {
        quoted_alpha as f64 / total_alpha as f64
    }
}

fn split_markdown_chapters(text: &str) -> Vec<(String, String)> {
    let mut chapters: Vec<(String, String)> = Vec::new();
    let mut current_title = "Document".to_string();
    let mut current_body = String::new();
    let mut saw_heading = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("## ")
            .or_else(|| trimmed.strip_prefix("# "))
        {
            if saw_heading || !current_body.trim().is_empty() {
                chapters.push((current_title, current_body));
                current_body = String::new();
            }
            current_title = rest.trim().to_string();
            saw_heading = true;
        } else {
            current_body.push_str(line);
            current_body.push('\n');
        }
    }
    if saw_heading || !current_body.trim().is_empty() {
        chapters.push((current_title, current_body));
    }
    chapters
}

fn split_sentences(text: &str) -> Vec<String> {
    const ABBREVS: &[&str] = &[
        "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "fig", "eq",
        "al", "no", "vol",
    ];
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\n' {
            // Blank line forces sentence boundary
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                    cur.clear();
                }
            } else {
                cur.push(' ');
            }
            i += 1;
            continue;
        }
        cur.push(ch);
        if matches!(ch, '.' | '!' | '?') {
            let next_is_digit = chars
                .get(i + 1)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false);
            let prev_is_digit = i > 0 && chars[i - 1].is_ascii_digit();
            let is_decimal = ch == '.' && prev_is_digit && next_is_digit;
            let is_ellipsis = ch == '.' && chars.get(i + 1) == Some(&'.');
            let is_abbrev = if ch == '.' {
                let last_token = cur
                    .trim_end_matches('.')
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim_matches(|c: char| !c.is_alphabetic() && c != '.')
                    .to_ascii_lowercase();
                ABBREVS.contains(&last_token.as_str())
            } else {
                false
            };

            if !is_decimal && !is_ellipsis && !is_abbrev {
                // Consume trailing closing quotes/brackets
                while let Some(&next_ch) = chars.get(i + 1) {
                    if matches!(next_ch, '"' | '\'' | '\u{201D}' | ')' | ']') {
                        cur.push(next_ch);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                    cur.clear();
                }
            }
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn extract_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ((ch == '\'' || ch == '-') && !cur.is_empty()) {
            cur.push(ch);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_matches(|c| c == '\'' || c == '-');
            if trimmed.chars().any(char::is_alphabetic) {
                words.push(trimmed.to_string());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_matches(|c| c == '\'' || c == '-');
        if trimmed.chars().any(char::is_alphabetic) {
            words.push(trimmed.to_string());
        }
    }
    words
}

/// Estimates English syllable count for readability indices (always >= 1 for alphabetic words).
#[must_use]
pub fn count_syllables(word: &str) -> usize {
    let cleaned: String = word
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.is_empty() {
        return 1;
    }
    if cleaned.len() <= 3 {
        return 1;
    }

    let bytes = cleaned.as_bytes();
    let is_vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');

    let mut count = 0usize;
    let mut prev_vowel = false;
    for &b in bytes {
        let v = is_vowel(b);
        if v && !prev_vowel {
            count += 1;
        }
        prev_vowel = v;
    }

    // Silent trailing 'e' unless preceded by consonant + 'l' (e.g. "table", "simple")
    if cleaned.ends_with('e') && count > 1 {
        let is_consonant_le =
            bytes.len() >= 3 && bytes[bytes.len() - 2] == b'l' && !is_vowel(bytes[bytes.len() - 3]);
        if !is_consonant_le {
            count -= 1;
        }
    }
    // Silent "-ed" unless preceded by 't' or 'd'
    if cleaned.ends_with("ed") && bytes.len() >= 4 && count > 1 {
        let prev = bytes[bytes.len() - 3];
        if prev != b't' && prev != b'd' && !is_vowel(prev) {
            count -= 1;
        }
    }

    count.max(1)
}

fn sentence_has_passive_voice(words: &[String]) -> bool {
    const BE_AUX: &[&str] = &["am", "is", "are", "was", "were", "be", "been", "being"];
    const IRREGULAR_PARTICIPLES: &[&str] = &[
        "begun",
        "broken",
        "brought",
        "built",
        "bought",
        "caught",
        "chosen",
        "cut",
        "done",
        "drawn",
        "driven",
        "eaten",
        "fallen",
        "felt",
        "fought",
        "found",
        "forgotten",
        "forgiven",
        "frozen",
        "given",
        "gotten",
        "grown",
        "heard",
        "held",
        "hidden",
        "hit",
        "hurt",
        "kept",
        "known",
        "laid",
        "led",
        "left",
        "lent",
        "lit",
        "lost",
        "made",
        "meant",
        "met",
        "paid",
        "proven",
        "put",
        "read",
        "ridden",
        "risen",
        "run",
        "said",
        "seen",
        "sent",
        "set",
        "shaken",
        "shot",
        "shown",
        "shut",
        "slept",
        "sold",
        "spent",
        "spoken",
        "stolen",
        "struck",
        "sung",
        "sunk",
        "sworn",
        "swept",
        "taken",
        "taught",
        "thought",
        "thrown",
        "told",
        "torn",
        "understood",
        "won",
        "worn",
        "woven",
        "written",
    ];
    const NON_PARTICIPLE_ED: &[&str] = &[
        "bed",
        "red",
        "fed",
        "shed",
        "sled",
        "need",
        "seed",
        "speed",
        "hundred",
        "naked",
        "wicked",
        "sacred",
        "tired",
        "excited",
        "bored",
        "interested",
    ];

    let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    for i in 0..lower.len() {
        if BE_AUX.contains(&lower[i].as_str()) {
            // Allow up to 2 intervening adverbs (e.g. "was not quickly written")
            for offset in 1..=3 {
                let Some(next) = lower.get(i + offset) else {
                    break;
                };
                if next == "not"
                    || next == "never"
                    || next == "already"
                    || next == "often"
                    || next.ends_with("ly")
                {
                    continue;
                }
                let is_participle = IRREGULAR_PARTICIPLES.contains(&next.as_str())
                    || (next.len() >= 4
                        && next.ends_with("ed")
                        && !NON_PARTICIPLE_ED.contains(&next.as_str()));
                if is_participle {
                    return true;
                }
                break;
            }
        }
    }
    false
}

fn is_nominalisation(word: &str) -> bool {
    const EXCEPTIONS: &[&str] = &[
        "station", "portion", "section", "nation", "question", "mention", "element", "moment",
        "garment", "segment", "comment", "student", "patient", "quality", "reality", "gravity",
        "society", "variety", "witness", "business", "darkness", "kindness",
    ];
    let lower = word.to_ascii_lowercase();
    if lower.len() < 7 || EXCEPTIONS.contains(&lower.as_str()) {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "isation", "ization", "ation", "ition", "tion", "sion", "ment", "ance", "ence", "ity",
        "ness", "ship",
    ];
    SUFFIXES.iter().any(|suf| lower.ends_with(suf))
}

fn compute_top_ngrams(words: &[String], top_k: usize) -> Vec<NgramFrequency> {
    const STOPWORDS: &[&str] = &[
        "the", "a", "an", "and", "or", "but", "of", "to", "in", "on", "at", "for", "with", "by",
        "from", "as", "is", "was", "are", "were", "be", "been", "it", "that", "this", "he", "she",
        "they", "we", "you", "i", "his", "her", "their", "not", "had", "has", "have",
    ];
    let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut counts: BTreeMap<(usize, String), usize> = BTreeMap::new();

    for n in [2usize, 3usize] {
        if lower.len() < n {
            continue;
        }
        for win in lower.windows(n) {
            if win.iter().all(|w| STOPWORDS.contains(&w.as_str())) {
                continue;
            }
            let key = win.join(" ");
            *counts.entry((n, key)).or_insert(0) += 1;
        }
    }

    let mut ranked: Vec<NgramFrequency> = counts
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .map(|((n, ngram), count)| NgramFrequency { ngram, n, count })
        .collect();
    ranked.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.n.cmp(&a.n))
            .then_with(|| a.ngram.cmp(&b.ngram))
    });
    ranked.truncate(top_k);
    ranked
}

// ---------------------------------------------------------------------------
// Writing-Streak Tracker (calendar-exact pure Rust)
// ---------------------------------------------------------------------------

/// One daily writing log entry (`YYYY-MM-DD`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritingSession {
    pub date_ymd: String,
    pub words_written: usize,
    pub duration_minutes: u32,
}

/// Summary report computed by [`WritingStreakTracker::summary`].
#[derive(Clone, Debug, PartialEq)]
pub struct WritingStreakReport {
    pub current_streak_days: usize,
    pub longest_streak_days: usize,
    pub total_words: usize,
    pub active_days: usize,
    pub daily_average_words: f64,
    pub daily_goal: usize,
    pub goal_met_days: usize,
}

/// Offline daily writing-streak tracker with atomic JSON persistence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WritingStreakTracker {
    pub daily_goal: usize,
    pub sessions: Vec<WritingSession>,
}

impl WritingStreakTracker {
    /// Creates a new tracker with a target daily word count.
    #[must_use]
    pub fn new(daily_goal: usize) -> Self {
        Self {
            daily_goal,
            sessions: Vec::new(),
        }
    }

    /// Logs or accumulates a session on `date_ymd` (`YYYY-MM-DD`).
    pub fn log_session(
        &mut self,
        date_ymd: &str,
        words_written: usize,
        duration_minutes: u32,
    ) -> Result<()> {
        let _ = parse_ymd_to_days(date_ymd)?;
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.date_ymd == date_ymd) {
            existing.words_written = existing.words_written.saturating_add(words_written);
            existing.duration_minutes = existing.duration_minutes.saturating_add(duration_minutes);
        } else {
            self.sessions.push(WritingSession {
                date_ymd: date_ymd.to_string(),
                words_written,
                duration_minutes,
            });
        }
        Ok(())
    }

    /// Computes active streak as of `today_ymd`, longest historical streak, totals, and goal stats.
    pub fn summary(&self, today_ymd: &str) -> Result<WritingStreakReport> {
        let today_days = parse_ymd_to_days(today_ymd)?;
        let mut by_day: BTreeMap<i64, usize> = BTreeMap::new();
        for s in &self.sessions {
            let d = parse_ymd_to_days(&s.date_ymd)?;
            if s.words_written > 0 {
                *by_day.entry(d).or_insert(0) += s.words_written;
            }
        }

        let active_days = by_day.len();
        let total_words: usize = by_day.values().sum();
        let daily_average_words = if active_days > 0 {
            total_words as f64 / active_days as f64
        } else {
            0.0
        };
        let goal_met_days = if self.daily_goal == 0 {
            active_days
        } else {
            by_day.values().filter(|&&w| w >= self.daily_goal).count()
        };

        // Longest consecutive day streak
        let days: Vec<i64> = by_day.keys().copied().collect();
        let mut longest = 0usize;
        let mut run = 0usize;
        let mut prev: Option<i64> = None;
        for &d in &days {
            if prev.map(|p| d == p + 1).unwrap_or(false) {
                run += 1;
            } else {
                run = 1;
            }
            longest = longest.max(run);
            prev = Some(d);
        }

        // Current streak anchored on today (or yesterday if user hasn't logged today yet)
        let mut current = 0usize;
        let anchor = if by_day.contains_key(&today_days) {
            Some(today_days)
        } else if by_day.contains_key(&(today_days - 1)) {
            Some(today_days - 1)
        } else {
            None
        };
        if let Some(mut cursor) = anchor {
            while by_day.contains_key(&cursor) {
                current += 1;
                cursor -= 1;
            }
        }

        Ok(WritingStreakReport {
            current_streak_days: current,
            longest_streak_days: longest,
            total_words,
            active_days,
            daily_average_words,
            daily_goal: self.daily_goal,
            goal_met_days,
        })
    }

    /// Serializes tracker state to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-prosepulse-streaks-v1".into()),
        );
        root.insert(
            "daily_goal".into(),
            JsonValue::Number(self.daily_goal as f64),
        );
        root.insert(
            "sessions".into(),
            JsonValue::Array(
                self.sessions
                    .iter()
                    .map(|s| {
                        let mut m = BTreeMap::new();
                        m.insert("date_ymd".into(), JsonValue::String(s.date_ymd.clone()));
                        m.insert(
                            "words_written".into(),
                            JsonValue::Number(s.words_written as f64),
                        );
                        m.insert(
                            "duration_minutes".into(),
                            JsonValue::Number(f64::from(s.duration_minutes)),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }

    /// Parses tracker state from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        let goal = val
            .get("daily_goal")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0) as usize;
        let mut tracker = Self::new(goal);
        if let Some(arr) = val.get("sessions").and_then(JsonValue::as_array) {
            for s in arr {
                let date = get_str(s, "date_ymd");
                let words = s
                    .get("words_written")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as usize;
                let mins = s
                    .get("duration_minutes")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u32;
                tracker.log_session(&date, words, mins)?;
            }
        }
        Ok(tracker)
    }

    /// Atomically saves tracker JSON to disk.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads tracker JSON from disk.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

/// Validates `YYYY-MM-DD` and returns days since Unix epoch (Howard Hinnant's civil-calendar algorithm).
pub(crate) fn parse_ymd_to_days(ymd: &str) -> Result<i64> {
    let parts: Vec<&str> = ymd.trim().split('-').collect();
    if parts.len() != 3 {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid ISO date '{ymd}' (expected YYYY-MM-DD)"
        )));
    }
    let y: i64 = parts[0]
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("invalid year in date '{ymd}'")))?;
    let m: u32 = parts[1]
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("invalid month in date '{ymd}'")))?;
    let d: u32 = parts[2]
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("invalid day in date '{ymd}'")))?;
    if !(1..=12).contains(&m) {
        return Err(HeyHoError::InvalidFormat(format!(
            "month out of range in date '{ymd}'"
        )));
    }
    let max_day = days_in_month(y, m);
    if d < 1 || d > max_day {
        return Err(HeyHoError::InvalidFormat(format!(
            "day out of range in date '{ymd}'"
        )));
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + (doe as i64) - 719_468)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn sanitize_svg_color(color: &str, fallback: &str) -> String {
    let trimmed = color.trim();
    if trimmed.starts_with('#')
        && (trimmed.len() == 4 || trimmed.len() == 7)
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        trimmed.to_string()
    } else {
        fallback.to_string()
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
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

fn str_vec_to_json(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::String(s.clone())).collect())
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

fn str_map_to_json(map: &BTreeMap<String, String>) -> JsonValue {
    let obj: BTreeMap<String, JsonValue> = map
        .iter()
        .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
        .collect();
    JsonValue::Object(obj)
}

fn json_to_str_map(val: Option<&JsonValue>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(JsonValue::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

/// Validates that an ArcBoard SVG renders cleanly as well-formed XML (helper for callers/tests).
pub fn render_arcboard_svg(timeline: &ArcTimeline) -> Result<String> {
    let svg = timeline.to_svg();
    validate_well_formed_xml(&svg)?;
    Ok(svg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("heyho_snowflake_{tag}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn fractalplan_10_steps_json_roundtrip_and_binder_compilation() {
        let dir = tmp_dir("fractal");
        let mut fp = SnowflakeProject::new("Solar Drift", "K. Ndlovu");
        fp.one_sentence_premise =
            "A botanist aboard a failing orbital greenhouse races to seed Mars.".into();
        fp.one_paragraph_pitch = "Setup, three crises, and a daring orbital landing.".into();
        fp.character_sheets.push(SnowflakeCharacter {
            id: "c1".into(),
            name: "Lindiwe".into(),
            storyline_summary: "Lead aero-botanist fighting oxygen collapse.".into(),
            motivation: "Preserve Earth's last heirloom grains.".into(),
            goal: "Deliver viable seed pods to Jezero dome.".into(),
            conflict: "Station commander wants to jettison the greenhouse.".into(),
            epiphany: "Survival demands shared governance, not solitary heroism.".into(),
        });
        fp.one_page_synopsis = "Expanded five-paragraph arc.".into();
        fp.character_synopses
            .insert("c1".into(), "Lindiwe's POV arc.".into());
        fp.four_page_synopsis = "Detailed four-page narrative breakdown.".into();
        fp.character_bible.push(SnowflakeCharacterBible {
            character_id: "c1".into(),
            name: "Lindiwe".into(),
            birth_date: "2041-08-12".into(),
            physical_description: "Soil-stained fingers, sharp gaze.".into(),
            history: "Trained in botanical cryogenics.".into(),
            motivation: "Preserve biodiversity.".into(),
            goal: "Save the greenhouse.".into(),
            conflict: "Resource rationing.".into(),
            epiphany: "Trust her crew.".into(),
            voice_notes: "Precise, dry humour.".into(),
            relationships: BTreeMap::from([("c2".into(), "Rival turned ally".into())]),
        });
        fp.scene_spreadsheet.push(SnowflakeSceneRow {
            id: "sc01".into(),
            chapter: 1,
            order: 1,
            pov_character: "Lindiwe".into(),
            title: "Frost on the Glass".into(),
            summary: "Coolant leak threatens the sorghum racks.".into(),
            conflict: "Airlock seal jams.".into(),
            estimated_pages: 4.5,
            word_target: Some(1_200),
            track_id: Some("main".into()),
        });
        fp.scene_drafts.insert(
            "sc01".into(),
            "Frost feathered across dome three before the alarm sounded.".into(),
        );

        assert_eq!(fp.completed_steps(), 10);

        let json_path = dir.join("fractal.json");
        fp.save_json(&json_path).unwrap();
        let loaded = SnowflakeProject::load_json(&json_path).unwrap();
        assert_eq!(loaded, fp);

        let md = loaded.compile_markdown();
        assert!(md.contains("# Solar Drift"));
        assert!(md.contains("## Chapter 1"));
        assert!(md.contains("Frost feathered across dome three"));

        let binder_dir = dir.join("compiled_binder");
        let binder = loaded.compile_to_binder(&binder_dir).unwrap();
        assert_eq!(binder.title, "Solar Drift");
        assert!(binder
            .items
            .iter()
            .any(|i| i.id == "sc01" && i.section == BinderSection::Draft));
        assert!(binder
            .items
            .iter()
            .any(|i| i.id == "fractal_synopses" && i.section == BinderSection::Research));
        let reloaded_binder = BinderProject::load(&binder_dir).unwrap();
        assert_eq!(
            reloaded_binder.read_item("sc01").unwrap(),
            "Frost feathered across dome three before the alarm sounded."
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arcboard_reordering_continuity_checks_and_well_formed_svg() {
        let mut board = ArcTimeline::new("Meridian Arcs");
        board.add_track(PlotTrack {
            id: "main".into(),
            name: "Main Plot".into(),
            kind: "plot".into(),
            color: "#2563eb".into(),
            order: 0,
        });
        board.add_track(PlotTrack {
            id: "sub".into(),
            name: "Mara Arc".into(),
            kind: "character".into(),
            color: "#16a34a".into(),
            order: 1,
        });
        board.add_act(ActMarker {
            id: "act1".into(),
            label: "Act I: Departure".into(),
            start_slot: 0,
            end_slot: 2,
            color: "#dbeafe".into(),
        });
        board.add_beat(BeatCard {
            id: "b1".into(),
            track_id: "main".into(),
            slot: 0,
            title: "Vault Discovery".into(),
            summary: "Find the chart".into(),
            pov_character: Some("Mara".into()),
            characters: vec!["Mara".into()],
            location: Some("Lisbon Archive".into()),
            act_id: Some("act1".into()),
            tension: 45,
            tags: vec!["inciting".into()],
        });
        board.add_beat(BeatCard {
            id: "b2".into(),
            track_id: "sub".into(),
            slot: 0,
            title: "Midnight Ambush".into(),
            summary: "Mara ambushed across the sea".into(),
            pov_character: Some("Mara".into()),
            characters: vec!["Mara".into()],
            location: Some("Azores Pier".into()),
            act_id: Some("act1".into()),
            tension: 85,
            tags: vec!["conflict".into()],
        });

        // Simultaneous bilocation conflict at slot 0 must be caught!
        let issues = board.check_continuity();
        assert!(issues
            .iter()
            .any(|i| i.kind == "character_bilocation_conflict"));

        // Moving b2 to slot 2 resolves the bilocation conflict
        board.reorder_beat("b2", "sub", 2).unwrap();
        assert!(board.check_continuity().is_empty());

        // Reordering tracks works deterministically
        board.reorder_track("sub", 0).unwrap();
        assert_eq!(board.tracks[0].id, "sub");
        assert_eq!(board.tracks[1].id, "main");

        // SVG export must be valid XML containing track labels and beat titles
        let svg = render_arcboard_svg(&board).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("Vault Discovery"));
        assert!(svg.contains("Act I: Departure"));

        // JSON roundtrip
        let reparsed = ArcTimeline::from_json(&board.to_json()).unwrap();
        assert_eq!(reparsed, board);
    }

    #[test]
    fn prosepulse_readability_passive_nominalisations_ngrams_pacing_and_streaks() {
        let manuscript = r#"# Chapter 1: Committee Deliberations
The comprehensive investigation was carefully conducted by the parliamentary oversight committee with exhaustive documentation and systematic evaluation of every administrative determination across the maritime ministry. The investigation was conducted slowly while every archival regulation was thoroughly examined by senior bureaucrats who favoured cautious procedural deliberation over immediate maritime intervention.

# Chapter 2: Flight
She sprinted down the dark alley. "Run!" Mara shouted. Boots hammered wet cobbles as the red lantern vanished behind thick coastal fog. "Keep moving!" Dorian yelled. Her pulse raced. The red lantern flickered once. Then darkness fell.
"#;

        let report = analyze_prose_pulse(manuscript);
        assert!(report.word_count >= 60);
        assert!(report.sentence_count >= 9);
        assert!(report.flesch_reading_ease.is_finite());
        assert!(report.flesch_kincaid_grade.is_finite());
        assert!(report.gunning_fog > 0.0);
        assert!(report.smog_grade > 0.0);
        assert!(report.coleman_liau_index.is_finite());
        assert!(report.automated_readability_index.is_finite());
        assert!(report.burstiness >= -1.0 && report.burstiness <= 1.0);
        assert!(report.passive_sentence_count >= 2);
        assert!(report.passive_voice_density > 0.0);
        assert!(report.nominalisation_count >= 5);
        assert!(report.nominalisation_per_1000_words > 0.0);
        assert!(report
            .top_repeated_ngrams
            .iter()
            .any(|g| g.ngram == "red lantern"));
        assert_eq!(report.pacing_curve.len(), 2);
        assert!(
            report.pacing_curve[1].action_pace_score > report.pacing_curve[0].action_pace_score,
            "expected action chapter ({:.2}) to pace faster than committee chapter ({:.2})",
            report.pacing_curve[1].action_pace_score,
            report.pacing_curve[0].action_pace_score
        );
        assert!(report.pacing_curve[1].dialogue_ratio > report.pacing_curve[0].dialogue_ratio);

        // Simple prose must score easier (higher FRE, lower grade levels) than dense academic prose
        let simple = analyze_prose_pulse(
            "The cat sat on the mat. The dog ran fast. Sun shines bright today.",
        );
        let dense = analyze_prose_pulse(
            "Methodological institutionalisation necessitates comprehensive operationalisation of interdisciplinary computational infrastructure. Notwithstanding methodological constraints, algorithmic prioritisation demonstrates substantial reclassification improvements."
        );
        assert!(simple.flesch_reading_ease > dense.flesch_reading_ease);
        assert!(simple.flesch_kincaid_grade < dense.flesch_kincaid_grade);
        assert!(simple.gunning_fog < dense.gunning_fog);
        assert!(simple.coleman_liau_index < dense.coleman_liau_index);
        assert!(simple.automated_readability_index < dense.automated_readability_index);

        // Explicit chapter pacing via analyze_chapters_pulse
        let explicit = analyze_chapters_pulse(&[
            (
                "Prologue".into(),
                "Cold wind blew across the ridge. Snow fell fast.".into(),
            ),
            (
                "Epilogue".into(),
                "\"We made it,\" she said. \"Finally!\"".into(),
            ),
        ]);
        assert_eq!(explicit.pacing_curve.len(), 2);
        assert_eq!(explicit.pacing_curve[0].chapter_title, "Prologue");

        // Writing-streak tracker across leap-year boundary (2024-02-28 -> 2024-02-29 -> 2024-03-01)
        let dir = tmp_dir("streaks");
        let mut tracker = WritingStreakTracker::new(500);
        tracker.log_session("2024-02-25", 600, 30).unwrap();
        tracker.log_session("2024-02-28", 400, 25).unwrap();
        tracker.log_session("2024-02-29", 350, 20).unwrap();
        tracker.log_session("2024-02-29", 400, 25).unwrap(); // accumulates same-day session -> 750
        tracker.log_session("2024-03-01", 820, 50).unwrap();

        let streak = tracker.summary("2024-03-01").unwrap();
        assert_eq!(streak.current_streak_days, 3);
        assert_eq!(streak.longest_streak_days, 3);
        assert_eq!(streak.active_days, 4);
        assert_eq!(streak.total_words, 2_570);
        assert_eq!(streak.goal_met_days, 3);

        // Yesterday-anchored streak still alive on 2024-03-02, broken on 2024-03-03
        assert_eq!(
            tracker.summary("2024-03-02").unwrap().current_streak_days,
            3
        );
        assert_eq!(
            tracker.summary("2024-03-03").unwrap().current_streak_days,
            0
        );

        // Atomic JSON roundtrip for writing streaks
        let path = dir.join("streaks.json");
        tracker.save_json(&path).unwrap();
        let reloaded = WritingStreakTracker::load_json(&path).unwrap();
        assert_eq!(reloaded, tracker);

        // Invalid non-leap date rejected
        assert!(tracker.log_session("2025-02-29", 100, 10).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arcboard_detects_all_structural_anomalies_and_escapes_svg_text() {
        let mut board = ArcTimeline::new("Stress <Test> & \"Quotes\"");
        board.add_track(PlotTrack {
            id: "t1".into(),
            name: "Plot <A> & B".into(),
            kind: "main".into(),
            color: "javascript:evil".into(), // sanitized to safe fallback
            order: 0,
        });
        board.add_act(ActMarker {
            id: "a1".into(),
            label: "Act 1".into(),
            start_slot: 0,
            end_slot: 2,
            color: "#dbeafe".into(),
        });
        board.add_act(ActMarker {
            id: "a2".into(),
            label: "Overlapping Act".into(),
            start_slot: 2,
            end_slot: 4,
            color: "#fef3c7".into(),
        });
        board.add_act(ActMarker {
            id: "a_bad".into(),
            label: "Inverted".into(),
            start_slot: 5,
            end_slot: 3,
            color: "#fee2e2".into(),
        });
        board.add_beat(BeatCard {
            id: "dup".into(),
            track_id: "missing_track".into(),
            slot: 3,
            title: "Beat <1>".into(),
            summary: String::new(),
            pov_character: None,
            characters: Vec::new(),
            location: None,
            act_id: Some("a1".into()), // slot 3 is outside a1 (0..=2)
            tension: 50,
            tags: Vec::new(),
        });
        board.add_beat(BeatCard {
            id: "dup".into(),
            track_id: "t1".into(),
            slot: 1,
            title: "Beat & 2".into(),
            summary: String::new(),
            pov_character: None,
            characters: Vec::new(),
            location: None,
            act_id: Some("missing_act".into()),
            tension: 90,
            tags: Vec::new(),
        });

        let issues = board.check_continuity();
        let kinds: BTreeSet<&str> = issues.iter().map(|i| i.kind.as_str()).collect();
        assert!(kinds.contains("duplicate_beat_id"));
        assert!(kinds.contains("orphan_track_reference"));
        assert!(kinds.contains("orphan_act_reference"));
        assert!(kinds.contains("beat_outside_act_bounds"));
        assert!(kinds.contains("inverted_act_range"));
        assert!(kinds.contains("overlapping_acts"));

        // Even with malicious color and XML metacharacters, SVG validates strictly
        let svg = render_arcboard_svg(&board).unwrap();
        assert!(!svg.contains("javascript:evil"));
        assert!(svg.contains("Plot &lt;A&gt; &amp; B"));
    }

    #[test]
    fn prosepulse_handles_empty_input_without_nan() {
        let empty = analyze_prose_pulse("   \n\t  ");
        assert_eq!(empty.word_count, 0);
        assert_eq!(empty.sentence_count, 0);
        assert_eq!(empty.flesch_reading_ease, 0.0);
        assert_eq!(empty.burstiness, 0.0);
        assert!(empty.smog_grade.is_finite());
    }
}
