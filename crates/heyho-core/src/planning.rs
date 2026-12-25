//! **`ArcBoard`, `CastBook` & `QuillBinder` Planning Models** — Timelines, Chronology, Entity Bible & Corkboard.
//!
//! - **Crate / Layer:** `heyho-core` (Narrative & Structural Planning Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; persisted atomically via `atomic_write`,
//!   uses overflow-safe `i64` arithmetic for historical/speculative chronology spans, and guards
//!   corkboard hierarchies against parent cycles and orphaned subtrees (`depth <= 16`).
//! - **Key Public APIs:** `Plotline`, `PlotCard`, `PlottrTimeline`, `ChronoEntity`, `ChronoEvent`,
//!   `ChronologyParadox`, `AeonChronology`, `EntityRelation`, `BibleEntity`, `WorldBible`,
//!   `CorkboardCard`, `Corkboard`, `PlanningWorkspace`.
//!
//! Stores 2D plotline-by-chapter grids (`ArcBoard`), dated chronology with automatic paradox
//! detection, structured World/Research Entity Bibles (`CastBook`), and cycle-safe Corkboard/Outliner
//! hierarchies (`QuillBinder`) in `planning.json`.

use crate::error::{HeyHoError, Result};
use crate::fs_safe::atomic_write;
use crate::json::{parse_json, JsonValue};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// 1. ArcBoard 2D Timeline Matrix
// ---------------------------------------------------------------------------

/// Horizontal narrative track (e.g., Main Plot, Character Arc, Research Aim).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plotline {
    pub id: String,
    pub name: String,
    pub color: String,
}

/// One scene card placed at the intersection of a plotline and chapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlotCard {
    pub id: String,
    pub plotline_id: String,
    pub chapter_id: String,
    pub order: usize,
    pub title: String,
    pub summary: String,
    pub tags: Vec<String>,
    pub linked_entities: Vec<String>,
}

/// `ArcBoard` 2D plotline-by-chapter timeline matrix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlottrTimeline {
    pub chapters: Vec<String>,
    pub plotlines: Vec<Plotline>,
    pub cards: Vec<PlotCard>,
}

impl PlottrTimeline {
    /// Returns cards for a given chapter in plot order.
    #[must_use]
    pub fn cards_for_chapter(&self, chapter_id: &str) -> Vec<&PlotCard> {
        let mut list: Vec<&PlotCard> = self
            .cards
            .iter()
            .filter(|c| c.chapter_id == chapter_id)
            .collect();
        list.sort_by_key(|c| c.order);
        list
    }

    /// Moves a card to a target chapter/plotline and updates order.
    pub fn move_card(
        &mut self,
        card_id: &str,
        new_chapter: &str,
        new_plotline: &str,
        order: usize,
    ) -> bool {
        if let Some(c) = self.cards.iter_mut().find(|c| c.id == card_id) {
            c.chapter_id = new_chapter.to_string();
            c.plotline_id = new_plotline.to_string();
            c.order = order;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// 2. ArcBoard Chronology (with Overflow-Safe Character-Age & Paradox Detection)
// ---------------------------------------------------------------------------

/// Temporal entity tracked across the chronology (character, institution, cohort, era).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChronoEntity {
    pub id: String,
    pub name: String,
    pub birth_year: Option<i32>,
    pub death_year: Option<i32>,
}

/// One dated chronological event with participating entities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChronoEvent {
    pub id: String,
    pub title: String,
    pub start_year: i32,
    pub end_year: Option<i32>,
    pub participants: Vec<String>,
    pub summary: String,
}

/// Chronological inconsistency detected by [`AeonChronology::detect_paradoxes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChronologyParadox {
    pub kind: String,
    pub event_id: Option<String>,
    pub entity_id: Option<String>,
    pub message: String,
}

/// `ArcBoard` dated chronology timeline with automatic overflow-safe character-age & paradox checking.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AeonChronology {
    pub entities: Vec<ChronoEntity>,
    pub events: Vec<ChronoEvent>,
}

impl AeonChronology {
    /// Computes an entity's age in `year` using checked `i32` subtraction
    /// (returns `None` if entity/birth year is unknown or difference overflows `i32`).
    #[must_use]
    pub fn character_age_at(&self, entity_id: &str, year: i32) -> Option<i32> {
        let ent = self.entities.iter().find(|e| e.id == entity_id)?;
        ent.birth_year.and_then(|b| year.checked_sub(b))
    }

    /// Computes an entity's exact age in `year` as `i64` (never overflows for any `i32` years).
    #[must_use]
    pub fn character_age_at_i64(&self, entity_id: &str, year: i32) -> Option<i64> {
        let ent = self.entities.iter().find(|e| e.id == entity_id)?;
        ent.birth_year.map(|b| i64::from(year) - i64::from(b))
    }

    /// Returns events sorted chronologically by `start_year`.
    #[must_use]
    pub fn sorted_events(&self) -> Vec<&ChronoEvent> {
        let mut v: Vec<&ChronoEvent> = self.events.iter().collect();
        v.sort_by_key(|e| (e.start_year, e.end_year.unwrap_or(e.start_year)));
        v
    }

    /// Detects lifespan inversions, inverted event intervals, pre-birth participation,
    /// post-mortem participation (including multi-year events ending after death),
    /// implausible ages, and unknown participant references using overflow-safe `i64` arithmetic.
    #[must_use]
    pub fn detect_paradoxes(&self) -> Vec<ChronologyParadox> {
        let mut paradoxes = Vec::new();
        let entity_map: BTreeMap<&str, &ChronoEntity> =
            self.entities.iter().map(|e| (e.id.as_str(), e)).collect();

        for ent in &self.entities {
            if let (Some(b), Some(d)) = (ent.birth_year, ent.death_year) {
                if d < b {
                    paradoxes.push(ChronologyParadox {
                        kind: "LIFESPAN_INVERSION".into(),
                        event_id: None,
                        entity_id: Some(ent.id.clone()),
                        message: format!("Entity '{}' dies ({d}) before birth ({b})", ent.name),
                    });
                }
            }
        }

        for ev in &self.events {
            if let Some(end) = ev.end_year {
                if end < ev.start_year {
                    paradoxes.push(ChronologyParadox {
                        kind: "EVENT_SPAN_INVERSION".into(),
                        event_id: Some(ev.id.clone()),
                        entity_id: None,
                        message: format!(
                            "Event '{}' ends ({end}) before it starts ({})",
                            ev.title, ev.start_year
                        ),
                    });
                }
            }

            let ev_end = ev.end_year.unwrap_or(ev.start_year);
            for pid in &ev.participants {
                match entity_map.get(pid.as_str()) {
                    None => {
                        paradoxes.push(ChronologyParadox {
                            kind: "UNKNOWN_PARTICIPANT".into(),
                            event_id: Some(ev.id.clone()),
                            entity_id: Some(pid.clone()),
                            message: format!(
                                "Event '{}' references undefined participant '{pid}'",
                                ev.title
                            ),
                        });
                    }
                    Some(ent) => {
                        if let Some(b) = ent.birth_year {
                            // Widen to `i64` before subtracting so extreme BCE/far-future `i32` years
                            // (e.g., `i32::MIN`..`i32::MAX`) can never overflow or panic.
                            let start_age = i64::from(ev.start_year) - i64::from(b);
                            let end_age = i64::from(ev_end) - i64::from(b);
                            if start_age < 0 {
                                paradoxes.push(ChronologyParadox {
                                    kind: "PRE_BIRTH_PARTICIPATION".into(),
                                    event_id: Some(ev.id.clone()),
                                    entity_id: Some(ent.id.clone()),
                                    message: format!(
                                        "'{}' participates in '{}' ({}) before birth ({b}, age {start_age})",
                                        ent.name, ev.title, ev.start_year
                                    ),
                                });
                            } else if end_age > 140 {
                                paradoxes.push(ChronologyParadox {
                                    kind: "IMPLAUSIBLE_AGE".into(),
                                    event_id: Some(ev.id.clone()),
                                    entity_id: Some(ent.id.clone()),
                                    message: format!(
                                        "'{}' is age {end_age} during '{}' ({ev_end})",
                                        ent.name, ev.title
                                    ),
                                });
                            }
                        }
                        if let Some(d) = ent.death_year {
                            if ev.start_year > d || ev_end > d {
                                let year_ref = ev.start_year.max(ev_end);
                                paradoxes.push(ChronologyParadox {
                                    kind: "POST_MORTEM_PARTICIPATION".into(),
                                    event_id: Some(ev.id.clone()),
                                    entity_id: Some(ent.id.clone()),
                                    message: format!(
                                        "'{}' participates in '{}' ({year_ref}) after death ({d})",
                                        ent.name, ev.title
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }

        paradoxes
    }
}

// ---------------------------------------------------------------------------
// 3. World / Entity Bible
// ---------------------------------------------------------------------------

/// Directed relationship between two World Bible entities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityRelation {
    pub target_id: String,
    pub relation: String,
}

/// Entity entry inside the World / Research Bible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BibleEntity {
    pub id: String,
    pub name: String,
    pub category: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub attributes: BTreeMap<String, String>,
    pub relationships: Vec<EntityRelation>,
}

/// Structured World / Entity Bible registry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorldBible {
    pub entities: Vec<BibleEntity>,
}

impl WorldBible {
    /// Finds an entity by exact id, name, or alias (case-insensitive).
    #[must_use]
    pub fn lookup(&self, query: &str) -> Option<&BibleEntity> {
        let q = query.trim().to_ascii_lowercase();
        self.entities.iter().find(|e| {
            e.id.to_ascii_lowercase() == q
                || e.name.to_ascii_lowercase() == q
                || e.aliases.iter().any(|a| a.to_ascii_lowercase() == q)
        })
    }
}

// ---------------------------------------------------------------------------
// 4. Corkboard & Outliner
// ---------------------------------------------------------------------------

/// Index card used in both visual Corkboard and hierarchical Outliner views.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorkboardCard {
    pub id: String,
    pub parent_id: Option<String>,
    pub order: usize,
    pub title: String,
    pub synopsis: String,
    pub label_color: String,
    pub status: String,
    pub word_count: usize,
    pub word_target: Option<usize>,
    pub pov: String,
    pub tags: Vec<String>,
}

/// Corkboard & Outliner deck.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Corkboard {
    pub cards: Vec<CorkboardCard>,
}

impl Corkboard {
    /// Returns cards in hierarchical outline order `(depth, &CorkboardCard)`.
    /// Safely guards against parent cycles (`A <-> B`) and appends any orphaned subtrees
    /// at root depth so no cards silently disappear from the outliner.
    #[must_use]
    pub fn outline_tree(&self) -> Vec<(usize, &CorkboardCard)> {
        let mut out = Vec::new();
        let mut visited: HashSet<usize> = HashSet::new();
        self.collect_children(None, 0, &mut visited, &mut out);

        // Append any remaining orphaned or cyclic cards in deterministic order at root depth.
        let mut remaining: Vec<(usize, &CorkboardCard)> = self
            .cards
            .iter()
            .enumerate()
            .filter(|(idx, _)| !visited.contains(idx))
            .collect();
        remaining.sort_by_key(|(_, c)| c.order);
        for (idx, card) in remaining {
            if visited.insert(idx) {
                out.push((0, card));
                self.collect_children(Some(&card.id), 1, &mut visited, &mut out);
            }
        }
        out
    }

    fn collect_children<'a>(
        &'a self,
        parent: Option<&str>,
        depth: usize,
        visited: &mut HashSet<usize>,
        out: &mut Vec<(usize, &'a CorkboardCard)>,
    ) {
        if depth > 16 {
            return;
        }
        let mut kids: Vec<(usize, &CorkboardCard)> = self
            .cards
            .iter()
            .enumerate()
            .filter(|(idx, c)| !visited.contains(idx) && c.parent_id.as_deref() == parent)
            .collect();
        kids.sort_by_key(|(_, c)| c.order);
        for (idx, k) in kids {
            if visited.insert(idx) {
                out.push((depth, k));
                self.collect_children(Some(&k.id), depth + 1, visited, out);
            }
        }
    }

    /// Total words across all corkboard cards (saturating on overflow).
    #[must_use]
    pub fn total_words(&self) -> usize {
        self.cards
            .iter()
            .map(|c| c.word_count)
            .fold(0usize, usize::saturating_add)
    }

    /// Total target words across cards defining `word_target` (saturating on overflow).
    #[must_use]
    pub fn total_target(&self) -> usize {
        self.cards
            .iter()
            .filter_map(|c| c.word_target)
            .fold(0usize, usize::saturating_add)
    }
}

// ---------------------------------------------------------------------------
// Unified Atomic Persistence Container
// ---------------------------------------------------------------------------

/// Complete project planning workspace persisted atomically as `planning.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanningWorkspace {
    pub timeline: PlottrTimeline,
    pub chronology: AeonChronology,
    pub world_bible: WorldBible,
    pub corkboard: Corkboard,
}

impl PlanningWorkspace {
    /// Atomically saves the planning workspace to `path`.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let json = self.to_json().to_pretty_string();
        atomic_write(path, &json)
    }

    /// Loads and validates a planning workspace from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::try_from_json(&val)
    }

    /// Strictly parses a [`PlanningWorkspace`] from a JSON object, rejecting wrong root types.
    pub fn try_from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "planning.json root must be a JSON object".into(),
            ));
        }
        Ok(Self::from_json(val))
    }

    /// Serializes the planning workspace into [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-planning-v1".into()),
        );

        // ArcBoard timeline matrix
        let mut tl = BTreeMap::new();
        tl.insert(
            "chapters".into(),
            JsonValue::Array(
                self.timeline
                    .chapters
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        tl.insert(
            "plotlines".into(),
            JsonValue::Array(
                self.timeline
                    .plotlines
                    .iter()
                    .map(|p| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(p.id.clone()));
                        m.insert("name".into(), JsonValue::String(p.name.clone()));
                        m.insert("color".into(), JsonValue::String(p.color.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        tl.insert(
            "cards".into(),
            JsonValue::Array(
                self.timeline
                    .cards
                    .iter()
                    .map(|c| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(c.id.clone()));
                        m.insert(
                            "plotline_id".into(),
                            JsonValue::String(c.plotline_id.clone()),
                        );
                        m.insert("chapter_id".into(), JsonValue::String(c.chapter_id.clone()));
                        m.insert("order".into(), JsonValue::Number(c.order as f64));
                        m.insert("title".into(), JsonValue::String(c.title.clone()));
                        m.insert("summary".into(), JsonValue::String(c.summary.clone()));
                        m.insert("tags".into(), str_vec_to_json(&c.tags));
                        m.insert(
                            "linked_entities".into(),
                            str_vec_to_json(&c.linked_entities),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert("timeline".into(), JsonValue::Object(tl));

        // ArcBoard chronology
        let mut ch = BTreeMap::new();
        ch.insert(
            "entities".into(),
            JsonValue::Array(
                self.chronology
                    .entities
                    .iter()
                    .map(|e| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(e.id.clone()));
                        m.insert("name".into(), JsonValue::String(e.name.clone()));
                        if let Some(b) = e.birth_year {
                            m.insert("birth_year".into(), JsonValue::Number(f64::from(b)));
                        }
                        if let Some(d) = e.death_year {
                            m.insert("death_year".into(), JsonValue::Number(f64::from(d)));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        ch.insert(
            "events".into(),
            JsonValue::Array(
                self.chronology
                    .events
                    .iter()
                    .map(|ev| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(ev.id.clone()));
                        m.insert("title".into(), JsonValue::String(ev.title.clone()));
                        m.insert(
                            "start_year".into(),
                            JsonValue::Number(f64::from(ev.start_year)),
                        );
                        if let Some(end) = ev.end_year {
                            m.insert("end_year".into(), JsonValue::Number(f64::from(end)));
                        }
                        m.insert("participants".into(), str_vec_to_json(&ev.participants));
                        m.insert("summary".into(), JsonValue::String(ev.summary.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        root.insert("chronology".into(), JsonValue::Object(ch));

        // World Bible
        let wb_arr: Vec<JsonValue> = self
            .world_bible
            .entities
            .iter()
            .map(|e| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::String(e.id.clone()));
                m.insert("name".into(), JsonValue::String(e.name.clone()));
                m.insert("category".into(), JsonValue::String(e.category.clone()));
                m.insert("aliases".into(), str_vec_to_json(&e.aliases));
                m.insert("summary".into(), JsonValue::String(e.summary.clone()));
                let attrs: BTreeMap<String, JsonValue> = e
                    .attributes
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                    .collect();
                m.insert("attributes".into(), JsonValue::Object(attrs));
                let rels: Vec<JsonValue> = e
                    .relationships
                    .iter()
                    .map(|r| {
                        let mut rm = BTreeMap::new();
                        rm.insert("target_id".into(), JsonValue::String(r.target_id.clone()));
                        rm.insert("relation".into(), JsonValue::String(r.relation.clone()));
                        JsonValue::Object(rm)
                    })
                    .collect();
                m.insert("relationships".into(), JsonValue::Array(rels));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("world_bible".into(), JsonValue::Array(wb_arr));

        // Corkboard
        let cb_arr: Vec<JsonValue> = self
            .corkboard
            .cards
            .iter()
            .map(|c| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::String(c.id.clone()));
                if let Some(ref p) = c.parent_id {
                    m.insert("parent_id".into(), JsonValue::String(p.clone()));
                }
                m.insert("order".into(), JsonValue::Number(c.order as f64));
                m.insert("title".into(), JsonValue::String(c.title.clone()));
                m.insert("synopsis".into(), JsonValue::String(c.synopsis.clone()));
                m.insert(
                    "label_color".into(),
                    JsonValue::String(c.label_color.clone()),
                );
                m.insert("status".into(), JsonValue::String(c.status.clone()));
                m.insert("word_count".into(), JsonValue::Number(c.word_count as f64));
                if let Some(wt) = c.word_target {
                    m.insert("word_target".into(), JsonValue::Number(wt as f64));
                }
                m.insert("pov".into(), JsonValue::String(c.pov.clone()));
                m.insert("tags".into(), str_vec_to_json(&c.tags));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("corkboard".into(), JsonValue::Array(cb_arr));

        JsonValue::Object(root)
    }

    /// Parses a [`PlanningWorkspace`] from [`JsonValue`].
    #[must_use]
    pub fn from_json(val: &JsonValue) -> Self {
        let mut ws = Self::default();
        if let Some(tl) = val.get("timeline") {
            ws.timeline.chapters = json_to_str_vec(tl.get("chapters"));
            if let Some(arr) = tl.get("plotlines").and_then(JsonValue::as_array) {
                for p in arr {
                    ws.timeline.plotlines.push(Plotline {
                        id: get_str(p, "id"),
                        name: get_str(p, "name"),
                        color: get_str(p, "color"),
                    });
                }
            }
            if let Some(arr) = tl.get("cards").and_then(JsonValue::as_array) {
                for c in arr {
                    ws.timeline.cards.push(PlotCard {
                        id: get_str(c, "id"),
                        plotline_id: get_str(c, "plotline_id"),
                        chapter_id: get_str(c, "chapter_id"),
                        order: c.get("order").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                        title: get_str(c, "title"),
                        summary: get_str(c, "summary"),
                        tags: json_to_str_vec(c.get("tags")),
                        linked_entities: json_to_str_vec(c.get("linked_entities")),
                    });
                }
            }
        }
        if let Some(ch) = val.get("chronology") {
            if let Some(arr) = ch.get("entities").and_then(JsonValue::as_array) {
                for e in arr {
                    ws.chronology.entities.push(ChronoEntity {
                        id: get_str(e, "id"),
                        name: get_str(e, "name"),
                        birth_year: e
                            .get("birth_year")
                            .and_then(JsonValue::as_f64)
                            .and_then(f64_to_i32_checked),
                        death_year: e
                            .get("death_year")
                            .and_then(JsonValue::as_f64)
                            .and_then(f64_to_i32_checked),
                    });
                }
            }
            if let Some(arr) = ch.get("events").and_then(JsonValue::as_array) {
                for ev in arr {
                    ws.chronology.events.push(ChronoEvent {
                        id: get_str(ev, "id"),
                        title: get_str(ev, "title"),
                        start_year: ev
                            .get("start_year")
                            .and_then(JsonValue::as_f64)
                            .and_then(f64_to_i32_checked)
                            .unwrap_or(0),
                        end_year: ev
                            .get("end_year")
                            .and_then(JsonValue::as_f64)
                            .and_then(f64_to_i32_checked),
                        participants: json_to_str_vec(ev.get("participants")),
                        summary: get_str(ev, "summary"),
                    });
                }
            }
        }
        if let Some(arr) = val.get("world_bible").and_then(JsonValue::as_array) {
            for e in arr {
                let mut attrs = BTreeMap::new();
                if let Some(am) = e.get("attributes").and_then(JsonValue::as_object) {
                    for (k, v) in am {
                        if let Some(s) = v.as_str() {
                            attrs.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let mut rels = Vec::new();
                if let Some(rarr) = e.get("relationships").and_then(JsonValue::as_array) {
                    for r in rarr {
                        rels.push(EntityRelation {
                            target_id: get_str(r, "target_id"),
                            relation: get_str(r, "relation"),
                        });
                    }
                }
                ws.world_bible.entities.push(BibleEntity {
                    id: get_str(e, "id"),
                    name: get_str(e, "name"),
                    category: get_str(e, "category"),
                    aliases: json_to_str_vec(e.get("aliases")),
                    summary: get_str(e, "summary"),
                    attributes: attrs,
                    relationships: rels,
                });
            }
        }
        if let Some(arr) = val.get("corkboard").and_then(JsonValue::as_array) {
            for c in arr {
                ws.corkboard.cards.push(CorkboardCard {
                    id: get_str(c, "id"),
                    parent_id: c
                        .get("parent_id")
                        .and_then(JsonValue::as_str)
                        .map(ToString::to_string),
                    order: c.get("order").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                    title: get_str(c, "title"),
                    synopsis: get_str(c, "synopsis"),
                    label_color: get_str(c, "label_color"),
                    status: get_str(c, "status"),
                    word_count: c.get("word_count").and_then(JsonValue::as_u64).unwrap_or(0)
                        as usize,
                    word_target: c
                        .get("word_target")
                        .and_then(JsonValue::as_u64)
                        .map(|n| n as usize),
                    pov: get_str(c, "pov"),
                    tags: json_to_str_vec(c.get("tags")),
                });
            }
        }
        ws
    }
}

fn f64_to_i32_checked(n: f64) -> Option<i32> {
    if !n.is_finite() || n.fract() != 0.0 || n < f64::from(i32::MIN) || n > f64::from(i32::MAX) {
        return None;
    }
    Some(n as i32)
}

fn str_vec_to_json(v: &[String]) -> JsonValue {
    JsonValue::Array(v.iter().map(|s| JsonValue::String(s.clone())).collect())
}

fn json_to_str_vec(v: Option<&JsonValue>) -> Vec<String> {
    v.and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn get_str(v: &JsonValue, key: &str) -> String {
    v.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn planning_models_atomic_roundtrip_and_chronology_paradoxes() {
        let mut ws = PlanningWorkspace::default();
        ws.timeline.chapters = vec!["ch1".into(), "ch2".into()];
        ws.timeline.plotlines.push(Plotline {
            id: "main".into(),
            name: "Main Plot".into(),
            color: "#0072B2".into(),
        });
        ws.timeline.cards.push(PlotCard {
            id: "c1".into(),
            plotline_id: "main".into(),
            chapter_id: "ch1".into(),
            order: 1,
            title: "Inciting Discovery".into(),
            summary: "Dr. Mokoena detects an unexpected deletion.".into(),
            tags: vec!["opening".into()],
            linked_entities: vec!["mokoena".into()],
        });

        ws.chronology.entities.push(ChronoEntity {
            id: "mokoena".into(),
            name: "Dr. Mokoena".into(),
            birth_year: Some(1985),
            death_year: Some(2050),
        });
        ws.chronology.events.push(ChronoEvent {
            id: "e_ok".into(),
            title: "Cohort Launch".into(),
            start_year: 2025,
            end_year: Some(2026),
            participants: vec!["mokoena".into()],
            summary: "Valid event at age 40".into(),
        });
        ws.chronology.events.push(ChronoEvent {
            id: "e_pre".into(),
            title: "Impossible Early Meeting".into(),
            start_year: 1980,
            end_year: None,
            participants: vec!["mokoena".into()],
            summary: "Before birth!".into(),
        });
        ws.chronology.events.push(ChronoEvent {
            id: "e_post".into(),
            title: "Posthumous Keynote".into(),
            start_year: 2055,
            end_year: Some(2054),
            participants: vec!["mokoena".into()],
            summary: "After death and inverted span!".into(),
        });

        assert_eq!(ws.chronology.character_age_at("mokoena", 2025), Some(40));
        let paradoxes = ws.chronology.detect_paradoxes();
        assert!(paradoxes
            .iter()
            .any(|p| p.kind == "PRE_BIRTH_PARTICIPATION"));
        assert!(paradoxes
            .iter()
            .any(|p| p.kind == "POST_MORTEM_PARTICIPATION"));
        assert!(paradoxes.iter().any(|p| p.kind == "EVENT_SPAN_INVERSION"));

        ws.world_bible.entities.push(BibleEntity {
            id: "mokoena".into(),
            name: "Dr. Mokoena".into(),
            category: "Character".into(),
            aliases: vec!["Thabo".into()],
            summary: "Lead geneticist".into(),
            attributes: BTreeMap::from([("affiliation".into(), "Wits".into())]),
            relationships: vec![],
        });
        assert!(ws.world_bible.lookup("thabo").is_some());

        ws.corkboard.cards.push(CorkboardCard {
            id: "part1".into(),
            parent_id: None,
            order: 0,
            title: "Part I".into(),
            synopsis: "Setup".into(),
            label_color: "#0072B2".into(),
            status: "revised".into(),
            word_count: 1200,
            word_target: Some(2000),
            pov: "Third".into(),
            tags: vec!["act1".into()],
        });
        ws.corkboard.cards.push(CorkboardCard {
            id: "scene1".into(),
            parent_id: Some("part1".into()),
            order: 0,
            title: "Scene 1".into(),
            synopsis: "Lab opening".into(),
            label_color: "#009E73".into(),
            status: "draft".into(),
            word_count: 850,
            word_target: Some(1000),
            pov: "Dr. Mokoena".into(),
            tags: vec![],
        });

        let tree = ws.corkboard.outline_tree();
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].0, 0);
        assert_eq!(tree[1].0, 1);
        assert_eq!(ws.corkboard.total_words(), 2050);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "heyho_planning_{}_{}.json",
            std::process::id(),
            nanos
        ));
        ws.save_atomic(&path).unwrap();
        let reloaded = PlanningWorkspace::load(&path).unwrap();
        assert_eq!(ws, reloaded);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn chronology_handles_extreme_i32_years_and_corkboard_preserves_cycles_and_orphans() {
        let mut chrono = AeonChronology::default();
        chrono.entities.push(ChronoEntity {
            id: "ancient".into(),
            name: "Extreme Boundary".into(),
            birth_year: Some(i32::MIN),
            death_year: Some(100),
        });
        chrono.events.push(ChronoEvent {
            id: "e_extreme".into(),
            title: "Modern Era".into(),
            start_year: 2026,
            end_year: Some(i32::MAX),
            participants: vec!["ancient".into()],
            summary: "Must not panic on i32 overflow".into(),
        });
        // i32 subtraction overflows -> returns None safely, i64 returns exact difference
        assert_eq!(chrono.character_age_at("ancient", 2026), None);
        assert!(chrono.character_age_at_i64("ancient", 2026).is_some());
        let paradoxes = chrono.detect_paradoxes();
        assert!(paradoxes.iter().any(|p| p.kind == "IMPLAUSIBLE_AGE"));
        assert!(paradoxes
            .iter()
            .any(|p| p.kind == "POST_MORTEM_PARTICIPATION"));

        // Corkboard with cyclic parents and orphaned parent must preserve ALL cards without infinite recursion
        let mut cb = Corkboard::default();
        cb.cards.push(CorkboardCard {
            id: "a".into(),
            parent_id: Some("b".into()),
            order: 0,
            title: "Cycle A".into(),
            synopsis: String::new(),
            label_color: String::new(),
            status: String::new(),
            word_count: usize::MAX,
            word_target: None,
            pov: String::new(),
            tags: vec![],
        });
        cb.cards.push(CorkboardCard {
            id: "b".into(),
            parent_id: Some("a".into()),
            order: 1,
            title: "Cycle B".into(),
            synopsis: String::new(),
            label_color: String::new(),
            status: String::new(),
            word_count: 10,
            word_target: None,
            pov: String::new(),
            tags: vec![],
        });
        cb.cards.push(CorkboardCard {
            id: "orphan".into(),
            parent_id: Some("deleted_parent".into()),
            order: 2,
            title: "Orphan".into(),
            synopsis: String::new(),
            label_color: String::new(),
            status: String::new(),
            word_count: 5,
            word_target: None,
            pov: String::new(),
            tags: vec![],
        });
        assert_eq!(cb.outline_tree().len(), 3);
        assert_eq!(cb.total_words(), usize::MAX);
    }
}
