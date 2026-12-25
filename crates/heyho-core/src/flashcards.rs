//! **`MemoDeck`** — Inline Flashcard Extractor, SM-2 Spaced-Repetition Scheduler & `.tsv`/`.apkg` Exporter.
//!
//! - **Crate / Layer:** `heyho-core` (Exclusive `hey-ho` Spaced-Repetition Learning Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; persists decks
//!   atomically via `atomic_write`/`atomic_write_bytes`, clamps SM-2 ease factors (`>= 1.3`) and
//!   intervals against `NaN`/overflow, and sanitizes tab/newline delimiters in `.tsv` exports.
//! - **Key Public APIs:** `MemoDeck` (`FlashcardDeck`), `CardKind`, `Flashcard`, `CardReviewState`,
//!   `review_card`, `extract_flashcards`, `export_tsv`, `export_apkg_bytes`.
//!
//! Extracts `Q:`/`A:`, `Question::Answer`, bidirectional `:::`, and `{{c1::cloze::hint}}` cards
//! from Markdown/LaTeX (skipping fenced code blocks), schedules reviews with SuperMemo-2 (SM-2),
//! and exports `.tsv` or self-contained `.apkg`-compatible ZIP archives.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, atomic_write_bytes};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use crate::zip::ZipWriter;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Locked product alias for [`FlashcardDeck`].
pub type MemoDeck = FlashcardDeck;

/// Kind of extracted flashcard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Basic,
    Cloze,
}

impl CardKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Cloze => "cloze",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cloze" => Self::Cloze,
            _ => Self::Basic,
        }
    }
}

/// One flashcard extracted from Markdown or LaTeX prose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flashcard {
    pub id: String,
    pub kind: CardKind,
    pub front: String,
    pub back: String,
    pub tags: Vec<String>,
    pub source: String,
    pub line_number: usize,
}

/// SuperMemo-2 (SM-2) spaced-repetition scheduling state for a single card.
#[derive(Clone, Debug, PartialEq)]
pub struct CardReviewState {
    pub card_id: String,
    pub repetitions: u32,
    pub interval_days: u32,
    pub ease_factor: f64,
    pub due_epoch_secs: u64,
    pub last_reviewed_epoch_secs: Option<u64>,
    pub lapses: u32,
}

impl CardReviewState {
    /// Initializes a fresh SM-2 state due immediately at `now_epoch_secs` with ease factor `2.5`.
    #[must_use]
    pub fn new(card_id: impl Into<String>, now_epoch_secs: u64) -> Self {
        Self {
            card_id: card_id.into(),
            repetitions: 0,
            interval_days: 0,
            ease_factor: 2.5,
            due_epoch_secs: now_epoch_secs,
            last_reviewed_epoch_secs: None,
            lapses: 0,
        }
    }

    /// Applies one SM-2 review rating (`quality` in `0..=5`) in place.
    pub fn apply_review(&mut self, quality: u8, now_epoch_secs: u64) -> Result<()> {
        *self = review_card(self, quality, now_epoch_secs)?;
        Ok(())
    }
}

/// Applies the canonical SuperMemo-2 (SM-2) spaced-repetition update for `quality` (`0..=5`).
///
/// - Rejects `quality > 5`.
/// - Quality `< 3` resets `repetitions` to `0`, schedules a 1-day interval, and increments `lapses`.
/// - Quality `>= 3` progresses intervals `1 -> 6 -> round(prev_interval * ease_factor)`.
/// - Ease factor updates via `EF' = EF + (0.1 - (5 - q) * (0.08 + (5 - q) * 0.02))`, clamped `>= 1.3`.
pub fn review_card(
    state: &CardReviewState,
    quality: u8,
    now_epoch_secs: u64,
) -> Result<CardReviewState> {
    if quality > 5 {
        return Err(HeyHoError::InvalidFormat(format!(
            "SM-2 review quality {quality} out of valid range 0..=5"
        )));
    }
    let q = f64::from(quality);
    let diff = 5.0 - q;
    // Canonical SuperMemo-2 (SM-2) ease-factor update: guard against non-finite serialized state
    // and enforce the 1.3 floor so repeated lapses cannot drive interval growth below 1.3x.
    let base_ef = if state.ease_factor.is_finite() {
        state.ease_factor.max(1.3)
    } else {
        2.5
    };
    let next_ef = (base_ef + (0.1 - diff * (0.08 + diff * 0.02))).max(1.3);

    let (next_reps, next_interval, next_lapses) = if quality < 3 {
        (0u32, 1u32, state.lapses.saturating_add(1))
    } else {
        let interval = match state.repetitions {
            0 => 1,
            1 => 6,
            _ => {
                let prev = f64::from(state.interval_days.max(1));
                (prev * next_ef).round().clamp(1.0, 36_500.0) as u32
            }
        };
        (state.repetitions.saturating_add(1), interval, state.lapses)
    };

    let due_epoch_secs =
        now_epoch_secs.saturating_add(u64::from(next_interval).saturating_mul(86_400));

    Ok(CardReviewState {
        card_id: state.card_id.clone(),
        repetitions: next_reps,
        interval_days: next_interval,
        ease_factor: next_ef,
        due_epoch_secs,
        last_reviewed_epoch_secs: Some(now_epoch_secs),
        lapses: next_lapses,
    })
}

/// Extracts flashcards inline from any Markdown or LaTeX manuscript:
/// - `Q: ...` / `A: ...` blocks (including `**Q:**`/`**A:**`, `\textbf{Q:}`/`\textbf{A:}`, and multi-line answers)
/// - `Question::Answer` single-line pairs (and `Question:::Answer` bidirectional pairs)
/// - `{{c1::cloze}}` and `{{c1::cloze::hint}}` Anki-compatible cloze deletions
///
/// Ignores fenced code blocks (` ``` ` / `~~~`) and inline backtick code spans.
#[must_use]
pub fn extract_flashcards(text: &str, source_label: &str) -> Vec<Flashcard> {
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut cards = Vec::new();
    let mut in_fence = false;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            i += 1;
            continue;
        }
        if in_fence || trimmed.is_empty() {
            i += 1;
            continue;
        }

        // 1. Q: ... / A: ... block
        if let Some(q_start) = strip_qa_prefix(trimmed, 'Q') {
            let start_line = i + 1;
            let mut q_lines = vec![q_start.to_string()];
            i += 1;
            while i < lines.len() {
                let t = lines[i].trim();
                if t.is_empty()
                    || t.starts_with("```")
                    || t.starts_with("~~~")
                    || strip_qa_prefix(t, 'A').is_some()
                    || strip_qa_prefix(t, 'Q').is_some()
                {
                    break;
                }
                q_lines.push(t.to_string());
                i += 1;
            }
            if i < lines.len() {
                if let Some(a_start) = strip_qa_prefix(lines[i].trim(), 'A') {
                    let mut a_lines = vec![a_start.to_string()];
                    i += 1;
                    while i < lines.len() {
                        let t = lines[i].trim();
                        if t.is_empty()
                            || t.starts_with("```")
                            || t.starts_with("~~~")
                            || t.starts_with('#')
                            || strip_qa_prefix(t, 'Q').is_some()
                        {
                            break;
                        }
                        a_lines.push(t.to_string());
                        i += 1;
                    }
                    let front_raw = q_lines.join(" ").trim().to_string();
                    let back_raw = a_lines.join(" ").trim().to_string();
                    if !front_raw.is_empty() && !back_raw.is_empty() {
                        let (front, mut tags) = strip_and_collect_tags(&front_raw);
                        let (back, back_tags) = strip_and_collect_tags(&back_raw);
                        tags.extend(back_tags);
                        tags.sort();
                        tags.dedup();
                        cards.push(make_card(
                            CardKind::Basic,
                            front,
                            back,
                            tags,
                            source_label,
                            start_line,
                        ));
                    }
                    continue;
                }
            }
            continue;
        }

        // 2. {{c1::cloze}} / {{c1::cloze::hint}} deletions
        if trimmed.contains("{{c") && trimmed.contains("::") && trimmed.contains("}}") {
            let cloze_cards = extract_cloze_cards_from_line(trimmed, source_label, i + 1);
            if !cloze_cards.is_empty() {
                cards.extend(cloze_cards);
                i += 1;
                continue;
            }
        }

        // 3. Question::Answer (or Question:::Answer bidirectional)
        if !looks_like_code_statement(trimmed) {
            if let Some((left, right, bidir)) = split_colon_flashcard(trimmed) {
                let (front, mut tags) = strip_and_collect_tags(left);
                let (back, back_tags) = strip_and_collect_tags(right);
                tags.extend(back_tags);
                tags.sort();
                tags.dedup();
                if !front.is_empty() && !back.is_empty() {
                    cards.push(make_card(
                        CardKind::Basic,
                        front.clone(),
                        back.clone(),
                        tags.clone(),
                        source_label,
                        i + 1,
                    ));
                    if bidir {
                        cards.push(make_card(
                            CardKind::Basic,
                            back,
                            front,
                            tags,
                            source_label,
                            i + 1,
                        ));
                    }
                }
            }
        }

        i += 1;
    }

    cards
}

/// Complete **MemoDeck** deck combining extracted flashcards with SM-2 review states.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlashcardDeck {
    pub name: String,
    pub cards: Vec<Flashcard>,
    pub states: BTreeMap<String, CardReviewState>,
}

impl FlashcardDeck {
    /// Creates an empty named MemoDeck.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            cards: Vec::new(),
            states: BTreeMap::new(),
        }
    }

    /// Extracts flashcards from `text`, merges them into the deck (preserving existing SM-2 states
    /// for unchanged card IDs), and initializes new cards as due at `now_epoch_secs`.
    pub fn ingest_document(
        &mut self,
        text: &str,
        source_label: &str,
        now_epoch_secs: u64,
    ) -> usize {
        let extracted = extract_flashcards(text, source_label);
        let mut added = 0usize;
        for card in extracted {
            if !self.cards.iter().any(|c| c.id == card.id) {
                self.states
                    .entry(card.id.clone())
                    .or_insert_with(|| CardReviewState::new(card.id.clone(), now_epoch_secs));
                self.cards.push(card);
                added += 1;
            }
        }
        added
    }

    /// Returns all cards whose SM-2 `due_epoch_secs <= now_epoch_secs`, ordered by earliest due date.
    #[must_use]
    pub fn due_cards(&self, now_epoch_secs: u64) -> Vec<&Flashcard> {
        let mut due: Vec<(u64, &Flashcard)> = self
            .cards
            .iter()
            .filter_map(|card| {
                let due_at = self
                    .states
                    .get(&card.id)
                    .map(|s| s.due_epoch_secs)
                    .unwrap_or(0);
                if due_at <= now_epoch_secs {
                    Some((due_at, card))
                } else {
                    None
                }
            })
            .collect();
        due.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
        due.into_iter().map(|(_, c)| c).collect()
    }

    /// Reviews `card_id` with SM-2 `quality` (`0..=5`) at `now_epoch_secs`, updating stored state.
    pub fn review(
        &mut self,
        card_id: &str,
        quality: u8,
        now_epoch_secs: u64,
    ) -> Result<CardReviewState> {
        if !self.cards.iter().any(|c| c.id == card_id) {
            return Err(HeyHoError::NotFound(format!(
                "flashcard '{card_id}' not found in deck '{}'",
                self.name
            )));
        }
        let current = self
            .states
            .get(card_id)
            .cloned()
            .unwrap_or_else(|| CardReviewState::new(card_id, now_epoch_secs));
        let next = review_card(&current, quality, now_epoch_secs)?;
        self.states.insert(card_id.to_string(), next.clone());
        Ok(next)
    }

    /// Exports all cards in this deck as an Anki-ready tab-separated `.tsv` string.
    #[must_use]
    pub fn export_tsv(&self) -> String {
        export_tsv(&self.cards)
    }

    /// Builds a self-contained `.apkg`-compatible ZIP package (`media`, `cards.json`, `deck.tsv`, `manifest.json`).
    pub fn export_apkg_bytes(&self) -> Result<Vec<u8>> {
        export_apkg_bytes(self)
    }

    /// Atomically writes a `.apkg`-compatible ZIP package to `path`.
    pub fn export_apkg_file(&self, path: &Path) -> Result<()> {
        let bytes = export_apkg_bytes(self)?;
        atomic_write_bytes(path, &bytes)
    }

    /// Serializes deck + SM-2 review states to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-memodeck-v1".into()),
        );
        root.insert("name".into(), JsonValue::String(self.name.clone()));
        root.insert(
            "cards".into(),
            JsonValue::Array(
                self.cards
                    .iter()
                    .map(|c| {
                        let mut m = BTreeMap::new();
                        m.insert("id".into(), JsonValue::String(c.id.clone()));
                        m.insert("kind".into(), JsonValue::String(c.kind.as_str().into()));
                        m.insert("front".into(), JsonValue::String(c.front.clone()));
                        m.insert("back".into(), JsonValue::String(c.back.clone()));
                        m.insert(
                            "tags".into(),
                            JsonValue::Array(
                                c.tags
                                    .iter()
                                    .map(|t| JsonValue::String(t.clone()))
                                    .collect(),
                            ),
                        );
                        m.insert("source".into(), JsonValue::String(c.source.clone()));
                        m.insert(
                            "line_number".into(),
                            JsonValue::Number(c.line_number as f64),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        let mut state_map = BTreeMap::new();
        for (id, st) in &self.states {
            let mut m = BTreeMap::new();
            m.insert("card_id".into(), JsonValue::String(st.card_id.clone()));
            m.insert(
                "repetitions".into(),
                JsonValue::Number(f64::from(st.repetitions)),
            );
            m.insert(
                "interval_days".into(),
                JsonValue::Number(f64::from(st.interval_days)),
            );
            m.insert("ease_factor".into(), JsonValue::Number(st.ease_factor));
            m.insert(
                "due_epoch_secs".into(),
                JsonValue::Number(st.due_epoch_secs as f64),
            );
            if let Some(last) = st.last_reviewed_epoch_secs {
                m.insert(
                    "last_reviewed_epoch_secs".into(),
                    JsonValue::Number(last as f64),
                );
            }
            m.insert("lapses".into(), JsonValue::Number(f64::from(st.lapses)));
            state_map.insert(id.clone(), JsonValue::Object(m));
        }
        root.insert("states".into(), JsonValue::Object(state_map));
        JsonValue::Object(root)
    }

    /// Deserializes a [`FlashcardDeck`] from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "MemoDeck JSON root must be an object".into(),
            ));
        }
        let mut deck = Self::new(
            val.get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("Default Deck"),
        );
        if let Some(arr) = val.get("cards").and_then(JsonValue::as_array) {
            for c in arr {
                deck.cards.push(Flashcard {
                    id: get_str(c, "id"),
                    kind: CardKind::parse(&get_str(c, "kind")),
                    front: get_str(c, "front"),
                    back: get_str(c, "back"),
                    tags: c
                        .get("tags")
                        .and_then(JsonValue::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(JsonValue::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default(),
                    source: get_str(c, "source"),
                    line_number: c
                        .get("line_number")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0) as usize,
                });
            }
        }
        if let Some(obj) = val.get("states").and_then(JsonValue::as_object) {
            for (k, st) in obj {
                let card_id = {
                    let s = get_str(st, "card_id");
                    if s.is_empty() {
                        k.clone()
                    } else {
                        s
                    }
                };
                deck.states.insert(
                    k.clone(),
                    CardReviewState {
                        card_id,
                        repetitions: st
                            .get("repetitions")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0) as u32,
                        interval_days: st
                            .get("interval_days")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0) as u32,
                        ease_factor: st
                            .get("ease_factor")
                            .and_then(JsonValue::as_f64)
                            .unwrap_or(2.5)
                            .max(1.3),
                        due_epoch_secs: st
                            .get("due_epoch_secs")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        last_reviewed_epoch_secs: st
                            .get("last_reviewed_epoch_secs")
                            .and_then(JsonValue::as_u64),
                        lapses: st.get("lapses").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                    },
                );
            }
        }
        Ok(deck)
    }

    /// Atomically persists deck and SM-2 state to a JSON file.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads deck and SM-2 state from a JSON file.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

/// Exports flashcards to Anki-importable tab-separated values (`.tsv`).
#[must_use]
pub fn export_tsv(cards: &[Flashcard]) -> String {
    let mut out = String::from("#separator:tab\n#html:false\n#columns:Front\tBack\tTags\n");
    for card in cards {
        let front = sanitize_tsv_cell(&card.front);
        let back = sanitize_tsv_cell(&card.back);
        let tags = card
            .tags
            .iter()
            .map(|t| sanitize_tsv_cell(t))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&front);
        out.push('\t');
        out.push_str(&back);
        out.push('\t');
        out.push_str(&tags);
        out.push('\n');
    }
    out
}

/// Packages a [`FlashcardDeck`] into a self-contained `.apkg`-compatible ZIP archive containing:
/// - `media`: JSON media map (`"{}"`)
/// - `cards.json`: full MemoDeck cards + SM-2 review states
/// - `deck.tsv`: clean tab-separated deck import file
/// - `manifest.json`: schema metadata, card count, and SHA-256 digests of archive components
pub fn export_apkg_bytes(deck: &FlashcardDeck) -> Result<Vec<u8>> {
    let media_bytes = b"{}".to_vec();
    let cards_json = deck.to_json().to_pretty_string();
    let deck_tsv = deck.export_tsv();

    let mut manifest = BTreeMap::new();
    manifest.insert(
        "schema".into(),
        JsonValue::String("heyho-memodeck-apkg-v1".into()),
    );
    manifest.insert("deck_name".into(), JsonValue::String(deck.name.clone()));
    manifest.insert(
        "card_count".into(),
        JsonValue::Number(deck.cards.len() as f64),
    );
    manifest.insert(
        "cards_json_sha256".into(),
        JsonValue::String(sha256_hex(cards_json.as_bytes())),
    );
    manifest.insert(
        "deck_tsv_sha256".into(),
        JsonValue::String(sha256_hex(deck_tsv.as_bytes())),
    );
    manifest.insert(
        "media_sha256".into(),
        JsonValue::String(sha256_hex(&media_bytes)),
    );
    let manifest_str = JsonValue::Object(manifest).to_pretty_string();

    let mut writer = ZipWriter::new();
    writer.add_deflated("media", &media_bytes)?;
    writer.add_deflated("cards.json", cards_json.as_bytes())?;
    writer.add_deflated("deck.tsv", deck_tsv.as_bytes())?;
    writer.add_deflated("manifest.json", manifest_str.as_bytes())?;
    writer.finish()
}

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

fn make_card(
    kind: CardKind,
    front: String,
    back: String,
    tags: Vec<String>,
    source: &str,
    line_number: usize,
) -> Flashcard {
    let key = format!("{source}|{}|{front}|{back}", kind.as_str());
    let id = format!("mc_{}", &sha256_hex(key.as_bytes())[..16]);
    Flashcard {
        id,
        kind,
        front,
        back,
        tags,
        source: source.to_string(),
        line_number,
    }
}

fn strip_qa_prefix(line: &str, letter: char) -> Option<&str> {
    let candidates = [
        format!("{letter}:"),
        format!("**{letter}:**"),
        format!("**{letter}**:"),
        format!("\\textbf{{{letter}:}}"),
        format!("\\textbf{{{letter}}}:"),
    ];
    for prefix in &candidates {
        if let Some(rest) = line.strip_prefix(prefix.as_str()) {
            return Some(rest.trim());
        }
    }
    None
}

#[derive(Clone, Debug)]
struct ClozeToken {
    start: usize,
    end: usize,
    index: usize,
    answer: String,
    hint: Option<String>,
}

fn extract_cloze_cards_from_line(
    line: &str,
    source_label: &str,
    line_number: usize,
) -> Vec<Flashcard> {
    let (clean_line, tags) = strip_and_collect_tags(line);
    let bytes = clean_line.as_bytes();
    let mut tokens: Vec<ClozeToken> = Vec::new();
    let mut i = 0usize;

    while i + 5 < bytes.len() {
        if bytes[i..].starts_with(b"{{c") {
            let mut j = i + 3;
            let num_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > num_start && bytes[j..].starts_with(b"::") {
                if let Ok(index) = clean_line[num_start..j].parse::<usize>() {
                    if let Some(rel_close) = clean_line[j + 2..].find("}}") {
                        let body = &clean_line[j + 2..j + 2 + rel_close];
                        let (answer, hint) = match body.split_once("::") {
                            Some((a, h)) => (
                                a.trim().to_string(),
                                Some(h.trim().to_string()).filter(|s| !s.is_empty()),
                            ),
                            None => (body.trim().to_string(), None),
                        };
                        let end = j + 2 + rel_close + 2;
                        if !answer.is_empty() {
                            tokens.push(ClozeToken {
                                start: i,
                                end,
                                index,
                                answer,
                                hint,
                            });
                        }
                        i = end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    if tokens.is_empty() {
        return Vec::new();
    }

    let indices: BTreeSet<usize> = tokens.iter().map(|t| t.index).collect();
    let mut out = Vec::new();

    for target_idx in indices {
        let mut front = String::new();
        let mut back = String::new();
        let mut cursor = 0usize;
        for tok in &tokens {
            front.push_str(&clean_line[cursor..tok.start]);
            back.push_str(&clean_line[cursor..tok.start]);
            if tok.index == target_idx {
                match &tok.hint {
                    Some(h) => front.push_str(&format!("[{h}]")),
                    None => front.push_str("[...]"),
                }
                back.push_str(&format!("**{}**", tok.answer));
            } else {
                front.push_str(&tok.answer);
                back.push_str(&tok.answer);
            }
            cursor = tok.end;
        }
        front.push_str(&clean_line[cursor..]);
        back.push_str(&clean_line[cursor..]);
        out.push(make_card(
            CardKind::Cloze,
            front.trim().to_string(),
            back.trim().to_string(),
            tags.clone(),
            source_label,
            line_number,
        ));
    }

    out
}

fn looks_like_code_statement(line: &str) -> bool {
    let trimmed = line.trim_start();
    const CODE_PREFIXES: &[&str] = &[
        "use ",
        "pub ",
        "fn ",
        "struct ",
        "enum ",
        "impl ",
        "let ",
        "const ",
        "static ",
        "type ",
        "mod ",
        "trait ",
        "#include",
        "namespace ",
        "std::",
        "crate::",
    ];
    CODE_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Splits `Question::Answer` or bidirectional `Question:::Answer` outside backticks.
fn split_colon_flashcard(line: &str) -> Option<(&str, &str, bool)> {
    let bytes = line.as_bytes();
    let mut in_code = false;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'`' {
            in_code = !in_code;
            i += 1;
            continue;
        }
        if !in_code && bytes[i] == b':' && bytes[i + 1] == b':' {
            let is_bidir = i + 2 < bytes.len() && bytes[i + 2] == b':';
            let sep_len = if is_bidir { 3 } else { 2 };
            let left = line[..i].trim();
            let right = line[i + sep_len..].trim();
            // Reject URL schemes or empty sides
            if !left.is_empty()
                && !right.is_empty()
                && !right.starts_with("//")
                && !left.ends_with("http")
                && !left.ends_with("https")
            {
                return Some((left, right, is_bidir));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn strip_and_collect_tags(input: &str) -> (String, Vec<String>) {
    let mut tags = Vec::new();
    let mut kept_tokens = Vec::new();
    for tok in input.split_whitespace() {
        if let Some(rest) = tok.strip_prefix('#') {
            if !rest.is_empty()
                && rest
                    .chars()
                    .next()
                    .map(char::is_alphabetic)
                    .unwrap_or(false)
                && rest
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '/' | '-' | '_'))
            {
                tags.push(rest.to_ascii_lowercase());
                continue;
            }
        }
        kept_tokens.push(tok);
    }
    (kept_tokens.join(" "), tags)
}

fn sanitize_tsv_cell(s: &str) -> String {
    s.replace('\t', " ")
        .replace('\r', "")
        .replace('\n', " ")
        .trim()
        .to_string()
}

fn get_str(val: &JsonValue, key: &str) -> String {
    val.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::ZipReader;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn extracts_qa_colon_and_cloze_cards_from_markdown_and_latex() {
        let doc = r#"# Genetics & Algorithms Study Notes

Q: What is the minimum ease factor enforced by SM-2?
A: 1.3 to prevent permanent ease-factor collapse. #spaced-repetition #sm2

**Q:** State Euler's identity in LaTeX.
**A:** $e^{i\pi} + 1 = 0$ #math/complex

Capital of South Africa (judicial)::Bloemfontein #geography
Read-depth CNV caller using Beta-Binomial:::ExomeDepth #genomics/cnv

The {{c1::mitochondrion}} synthesizes {{c2::ATP::energy molecule}} via oxidative phosphorylation. #biology

```rust
use std::collections::BTreeMap;
// Not::AFlashcard inside fenced code
```
"#;

        let cards = extract_flashcards(doc, "notes.md");
        // 2 Q/A + 1 basic :: + 2 bidirectional ::: + 2 cloze (c1, c2) = 7 cards
        assert_eq!(cards.len(), 7);
        assert_eq!(cards[0].kind, CardKind::Basic);
        assert_eq!(
            cards[0].front,
            "What is the minimum ease factor enforced by SM-2?"
        );
        assert_eq!(cards[0].tags, vec!["sm2", "spaced-repetition"]);

        assert_eq!(cards[1].back, "$e^{i\\pi} + 1 = 0$");
        assert_eq!(cards[2].front, "Capital of South Africa (judicial)");
        assert_eq!(cards[2].back, "Bloemfontein");

        // Bidirectional ::: produces both directions
        assert_eq!(cards[3].front, "Read-depth CNV caller using Beta-Binomial");
        assert_eq!(cards[3].back, "ExomeDepth");
        assert_eq!(cards[4].front, "ExomeDepth");
        assert_eq!(cards[4].back, "Read-depth CNV caller using Beta-Binomial");

        // Cloze deletions c1 and c2
        assert_eq!(cards[5].kind, CardKind::Cloze);
        assert_eq!(
            cards[5].front,
            "The [...] synthesizes ATP via oxidative phosphorylation."
        );
        assert!(cards[5].back.contains("**mitochondrion**"));

        assert_eq!(cards[6].kind, CardKind::Cloze);
        assert_eq!(
            cards[6].front,
            "The mitochondrion synthesizes [energy molecule] via oxidative phosphorylation."
        );
        assert!(cards[6].back.contains("**ATP**"));
    }

    #[test]
    fn sm2_scheduler_intervals_ease_floor_and_lapse_reset() {
        let t0 = 1_700_000_000u64;
        let s0 = CardReviewState::new("c1", t0);

        // Rep 1 (quality 5): interval = 1 day, EF = 2.6
        let s1 = review_card(&s0, 5, t0).unwrap();
        assert_eq!(s1.repetitions, 1);
        assert_eq!(s1.interval_days, 1);
        assert!((s1.ease_factor - 2.6).abs() < 1e-9);
        assert_eq!(s1.due_epoch_secs, t0 + 86_400);

        // Rep 2 (quality 4): interval = 6 days, EF unchanged (2.6)
        let s2 = review_card(&s1, 4, t0 + 86_400).unwrap();
        assert_eq!(s2.repetitions, 2);
        assert_eq!(s2.interval_days, 6);
        assert!((s2.ease_factor - 2.6).abs() < 1e-9);

        // Rep 3 (quality 4): interval = round(6 * 2.6) = 16 days
        let s3 = review_card(&s2, 4, t0 + 7 * 86_400).unwrap();
        assert_eq!(s3.repetitions, 3);
        assert_eq!(s3.interval_days, 16);

        // Lapse (quality 1): repetitions reset to 0, interval = 1, lapses incremented
        let s4 = review_card(&s3, 1, t0 + 23 * 86_400).unwrap();
        assert_eq!(s4.repetitions, 0);
        assert_eq!(s4.interval_days, 1);
        assert_eq!(s4.lapses, 1);

        // Repeated failures clamp ease_factor strictly at 1.3
        let mut cur = s4;
        for step in 0..10 {
            cur = review_card(&cur, 0, t0 + (30 + step) * 86_400).unwrap();
        }
        assert!((cur.ease_factor - 1.3).abs() < 1e-9);

        // Invalid quality > 5 rejected
        assert!(review_card(&cur, 6, t0).is_err());
    }

    #[test]
    fn memodeck_json_persistence_tsv_and_apkg_zip_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("heyho_memodeck_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let now = 1_750_000_000u64;
        let mut deck = FlashcardDeck::new("Thesis Viva Deck");
        let added = deck.ingest_document(
            "Q: What ensures crash-safe writes?\nA: Atomic rename after fsync. #systems\n\n{{c1::Truvari}} performs geometric SV merging. #bioinformatics\n",
            "ch3.md",
            now,
        );
        assert_eq!(added, 2);
        assert_eq!(deck.due_cards(now).len(), 2);

        let first_id = deck.cards[0].id.clone();
        deck.review(&first_id, 5, now).unwrap();
        assert_eq!(deck.due_cards(now).len(), 1);
        assert_eq!(deck.due_cards(now + 86_400).len(), 2);

        // Atomic JSON roundtrip
        let json_path = dir.join("deck.json");
        deck.save_json(&json_path).unwrap();
        let loaded = FlashcardDeck::load_json(&json_path).unwrap();
        assert_eq!(loaded, deck);

        // TSV export
        let tsv = loaded.export_tsv();
        assert!(tsv.starts_with("#separator:tab\n"));
        assert!(tsv.contains("Atomic rename after fsync.\tsystems"));

        // .apkg ZIP package export & ZipReader integrity check
        let apkg_path = dir.join("viva.apkg");
        loaded.export_apkg_file(&apkg_path).unwrap();
        let apkg_bytes = fs::read(&apkg_path).unwrap();
        let reader = ZipReader::from_bytes(&apkg_bytes).unwrap();
        assert_eq!(
            std::str::from_utf8(&reader.get("media").unwrap().data).unwrap(),
            "{}"
        );
        let cards_json_raw = std::str::from_utf8(&reader.get("cards.json").unwrap().data).unwrap();
        let reparsed_from_apkg =
            FlashcardDeck::from_json(&parse_json(cards_json_raw).unwrap()).unwrap();
        assert_eq!(reparsed_from_apkg.cards.len(), 2);
        let manifest_raw = std::str::from_utf8(&reader.get("manifest.json").unwrap().data).unwrap();
        assert!(manifest_raw.contains("heyho-memodeck-apkg-v1"));
        assert!(reader.get("deck.tsv").is_some());

        // Re-ingesting identical document adds 0 duplicates and preserves SM-2 review state
        let re_added = loaded.clone().ingest_document(
            "Q: What ensures crash-safe writes?\nA: Atomic rename after fsync. #systems\n",
            "ch3.md",
            now + 100,
        );
        assert_eq!(re_added, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn latex_qa_and_tsv_sanitization_never_corrupt_columns() {
        let latex = r#"
\textbf{Q:} Why use GroupKFold by family?
\textbf{A:} Prevents sibling leakage across
training and validation folds. #ml/cv

Multi-cloze: {{c1::ACMG}} and {{c1::ClinGen}} define tiering.
"#;
        let cards = extract_flashcards(latex, "methods.tex");
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].tags, vec!["ml/cv"]);
        assert_eq!(
            cards[1].front,
            "Multi-cloze: [...] and [...] define tiering."
        );

        // Every data line in TSV must have strictly 3 tab-separated columns (2 tabs)
        let tsv = export_tsv(&cards);
        for line in tsv.lines().filter(|l| !l.starts_with('#')) {
            assert_eq!(line.matches('\t').count(), 2, "broken TSV row: {line}");
        }
    }
}
