//! **`CastBook`** — Story-Bible, Chapter & Scene Codec (`.yw7` XML Format Compatible).
//!
//! - **Crate / Layer:** `heyho-core` (Long-Form Narrative & Story-Bible Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; enforces XML 1.0
//!   escaping, rejects XXE `<!ENTITY` declarations via `validate_well_formed_xml`, caps element
//!   nesting at `MAX_XML_NESTING_DEPTH = 64`, and persists files via `atomic_write`.
//! - **Key Public APIs:** `CastBook`, `CastBookProject`, `SceneStatus`, `ChapterSheet`, `SceneCard`,
//!   `CharacterSheet`, `LocationSheet`, `ItemSheet`, `import_yw7_xml`, `export_yw7_xml`,
//!   `scene_status_breakdown`.
//!
//! Round-trips chapters, scenes, POV characters, scene status/word targets, goal/conflict/outcome
//! beats, characters, locations, and items in `.yw7`-compatible XML and compiles active chapters to Markdown.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::atomic_write;
use crate::xml::{validate_well_formed_xml, xml_escape, xml_unescape};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MAX_XML_NESTING_DEPTH: usize = 64;

/// Locked product alias for [`CastBookProject`].
pub type CastBook = CastBookProject;

/// Scene drafting status matching yWriter 7 numeric status codes (`1`..`5`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum SceneStatus {
    #[default]
    Outline,
    Draft,
    FirstEdit,
    SecondEdit,
    Done,
    Custom(String),
}

impl SceneStatus {
    /// Returns the canonical yWriter 7 status code string (`"1"`..`"5"` or custom value).
    #[must_use]
    pub fn yw7_code(&self) -> &str {
        match self {
            Self::Outline => "1",
            Self::Draft => "2",
            Self::FirstEdit => "3",
            Self::SecondEdit => "4",
            Self::Done => "5",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Returns a human-readable display label.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Outline => "Outline",
            Self::Draft => "Draft",
            Self::FirstEdit => "1st Edit",
            Self::SecondEdit => "2nd Edit",
            Self::Done => "Done",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parses either a numeric yWriter 7 status (`1`..`5`) or a human-readable label.
    #[must_use]
    pub fn from_yw7_str(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "" | "1" | "outline" => Self::Outline,
            "2" | "draft" => Self::Draft,
            "3" | "1st edit" | "first edit" | "first_edit" => Self::FirstEdit,
            "4" | "2nd edit" | "second edit" | "second_edit" => Self::SecondEdit,
            "5" | "done" | "final" => Self::Done,
            _ => Self::Custom(trimmed.to_string()),
        }
    }
}

/// One chapter container in a CastBook / `.yw7` project.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChapterSheet {
    pub id: String,
    pub title: String,
    pub description: String,
    pub chapter_type: String,
    pub is_unused: bool,
    pub scene_ids: Vec<String>,
}

/// One narrative scene card preserving POV, status, targets, goal/conflict/outcome, and entity links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SceneCard {
    pub id: String,
    pub title: String,
    pub description: String,
    pub content: String,
    pub pov_character_id: Option<String>,
    pub status: SceneStatus,
    pub word_count: usize,
    pub word_target: Option<usize>,
    pub goal: String,
    pub conflict: String,
    pub outcome: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub character_ids: Vec<String>,
    pub location_ids: Vec<String>,
    pub item_ids: Vec<String>,
    pub day: Option<String>,
    pub hour: Option<String>,
    pub minute: Option<String>,
}

impl SceneCard {
    /// Computes the live whitespace-delimited word count of [`Self::content`].
    #[must_use]
    pub fn computed_word_count(&self) -> usize {
        self.content.split_whitespace().count()
    }
}

/// Character profile card in the CastBook story bible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CharacterSheet {
    pub id: String,
    pub name: String,
    pub full_name: String,
    pub aka: String,
    pub description: String,
    pub bio: String,
    pub goals: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub is_major: bool,
}

/// Location / setting profile card in the CastBook story bible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocationSheet {
    pub id: String,
    pub name: String,
    pub aka: String,
    pub description: String,
    pub tags: Vec<String>,
}

/// Prop / artefact profile card in the CastBook story bible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemSheet {
    pub id: String,
    pub name: String,
    pub aka: String,
    pub description: String,
    pub tags: Vec<String>,
}

/// Complete CastBook / yWriter 7 (`.yw7`) project model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CastBookProject {
    pub title: String,
    pub author: String,
    pub author_bio: String,
    pub description: String,
    pub word_target: Option<usize>,
    pub chapters: Vec<ChapterSheet>,
    pub scenes: Vec<SceneCard>,
    pub characters: Vec<CharacterSheet>,
    pub locations: Vec<LocationSheet>,
    pub items: Vec<ItemSheet>,
}

impl CastBookProject {
    /// Creates an empty CastBook project with title and author metadata.
    #[must_use]
    pub fn new(title: impl Into<String>, author: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            author: author.into(),
            ..Self::default()
        }
    }

    /// Returns all scenes belonging to `chapter_id` in chapter order.
    #[must_use]
    pub fn scenes_for_chapter(&self, chapter_id: &str) -> Vec<&SceneCard> {
        let Some(chapter) = self.chapters.iter().find(|c| c.id == chapter_id) else {
            return Vec::new();
        };
        chapter
            .scene_ids
            .iter()
            .filter_map(|sid| self.scenes.iter().find(|s| s.id == *sid))
            .collect()
    }

    /// Looks up a character sheet by ID.
    #[must_use]
    pub fn find_character(&self, id: &str) -> Option<&CharacterSheet> {
        self.characters.iter().find(|c| c.id == id)
    }

    /// Looks up a location sheet by ID.
    #[must_use]
    pub fn find_location(&self, id: &str) -> Option<&LocationSheet> {
        self.locations.iter().find(|l| l.id == id)
    }

    /// Looks up an item sheet by ID.
    #[must_use]
    pub fn find_item(&self, id: &str) -> Option<&ItemSheet> {
        self.items.iter().find(|i| i.id == id)
    }

    /// Total word count across all scenes (prefers live content word count when content is non-empty).
    #[must_use]
    pub fn total_word_count(&self) -> usize {
        self.scenes
            .iter()
            .map(|s| {
                let live = s.computed_word_count();
                if live > 0 {
                    live
                } else {
                    s.word_count
                }
            })
            .sum()
    }

    /// Exports the project as a well-formed `.yw7` XML string.
    pub fn to_yw7_xml(&self) -> Result<String> {
        export_yw7_xml(self)
    }

    /// Atomically writes this project to a `.yw7` file on disk.
    pub fn save_yw7(&self, path: &Path) -> Result<()> {
        let xml = export_yw7_xml(self)?;
        atomic_write(path, &xml)
    }

    /// Loads and parses a `.yw7` XML file from disk.
    pub fn load_yw7(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        import_yw7_xml(&raw)
    }

    /// Compiles active chapters and their ordered scenes into clean Markdown.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.title));
        if !self.author.is_empty() {
            out.push_str(&format!("*By {}*\n\n", self.author));
        }
        for chapter in self.chapters.iter().filter(|c| !c.is_unused) {
            out.push_str(&format!("## {}\n\n", chapter.title));
            if !chapter.description.is_empty() {
                out.push_str(&format!("> {}\n\n", chapter.description));
            }
            for scene in self.scenes_for_chapter(&chapter.id) {
                out.push_str(&format!("### {}\n\n", scene.title));
                if !scene.content.trim().is_empty() {
                    out.push_str(scene.content.trim());
                    out.push_str("\n\n");
                } else if !scene.description.trim().is_empty() {
                    out.push_str(scene.description.trim());
                    out.push_str("\n\n");
                }
            }
        }
        out
    }
}

/// Imports a `.yw7`-compatible XML document into a [`CastBookProject`].
///
/// Strictly validates XML well-formedness and rejects XXE `<!ENTITY` declarations
/// and deep nesting attacks before parsing.
pub fn import_yw7_xml(xml: &str) -> Result<CastBookProject> {
    // Two-stage defense: verify well-formedness and block `<!ENTITY` XXE declarations before
    // building the depth-bounded DOM (`MAX_XML_NESTING_DEPTH = 64`).
    validate_well_formed_xml(xml)?;
    let root = parse_xml_document(xml)?;
    let root_upper = root.name.to_ascii_uppercase();
    if root_upper != "YWRITER7" && root_upper != "YWRITER6" && root_upper != "CASTBOOK" {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported CastBook/yWriter root element '<{}>' (expected <YWRITER7>)",
            root.name
        )));
    }

    let mut project = CastBookProject::default();

    if let Some(proj_el) = root.child_ci("PROJECT") {
        project.title = proj_el.child_text_ci("Title").unwrap_or_default();
        project.author = proj_el.child_text_ci("AuthorName").unwrap_or_default();
        project.author_bio = proj_el.child_text_ci("Bio").unwrap_or_default();
        project.description = proj_el.child_text_ci("Desc").unwrap_or_default();
        project.word_target = proj_el
            .child_text_ci("WordTarget")
            .and_then(|s| parse_optional_usize(&s));
    }

    if let Some(chars_el) = root.child_ci("CHARACTERS") {
        for ch in chars_el.children_ci("CHARACTER") {
            let name = ch
                .child_text_ci("Title")
                .or_else(|| ch.child_text_ci("Name"))
                .unwrap_or_default();
            let is_major = ch
                .child_text_ci("Major")
                .map(|v| parse_yw7_bool(&v))
                .unwrap_or(false);
            project.characters.push(CharacterSheet {
                id: ch.child_text_ci("ID").unwrap_or_default(),
                name,
                full_name: ch.child_text_ci("FullName").unwrap_or_default(),
                aka: ch.child_text_ci("AKA").unwrap_or_default(),
                description: ch.child_text_ci("Desc").unwrap_or_default(),
                bio: ch.child_text_ci("Bio").unwrap_or_default(),
                goals: ch.child_text_ci("Goals").unwrap_or_default(),
                notes: ch.child_text_ci("Notes").unwrap_or_default(),
                tags: split_tags(ch.child_text_ci("Tags").as_deref()),
                is_major,
            });
        }
    }

    if let Some(locs_el) = root.child_ci("LOCATIONS") {
        for loc in locs_el.children_ci("LOCATION") {
            let name = loc
                .child_text_ci("Title")
                .or_else(|| loc.child_text_ci("Name"))
                .unwrap_or_default();
            project.locations.push(LocationSheet {
                id: loc.child_text_ci("ID").unwrap_or_default(),
                name,
                aka: loc.child_text_ci("AKA").unwrap_or_default(),
                description: loc.child_text_ci("Desc").unwrap_or_default(),
                tags: split_tags(loc.child_text_ci("Tags").as_deref()),
            });
        }
    }

    if let Some(items_el) = root.child_ci("ITEMS") {
        for item in items_el.children_ci("ITEM") {
            let name = item
                .child_text_ci("Title")
                .or_else(|| item.child_text_ci("Name"))
                .unwrap_or_default();
            project.items.push(ItemSheet {
                id: item.child_text_ci("ID").unwrap_or_default(),
                name,
                aka: item.child_text_ci("AKA").unwrap_or_default(),
                description: item.child_text_ci("Desc").unwrap_or_default(),
                tags: split_tags(item.child_text_ci("Tags").as_deref()),
            });
        }
    }

    if let Some(scenes_el) = root.child_ci("SCENES") {
        for sc in scenes_el.children_ci("SCENE") {
            let character_ids: Vec<String> = sc
                .child_ci("Characters")
                .map(|c| {
                    c.children_ci("CharID")
                        .into_iter()
                        .map(|n| n.text.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let location_ids: Vec<String> = sc
                .child_ci("Locations")
                .map(|l| {
                    l.children_ci("LocID")
                        .into_iter()
                        .map(|n| n.text.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let item_ids: Vec<String> = sc
                .child_ci("Items")
                .map(|it| {
                    it.children_ci("ItemID")
                        .into_iter()
                        .map(|n| n.text.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            // Explicit <PovID> overrides; otherwise yWriter 7 convention uses first <CharID>.
            let explicit_pov = sc
                .child_text_ci("PovID")
                .or_else(|| sc.child_text_ci("POV"))
                .map(|s| s.trim().to_string());
            let pov_character_id = match explicit_pov {
                Some(ref s) if s == "__NONE__" => None,
                Some(s) if !s.is_empty() => Some(s),
                _ => character_ids.first().cloned(),
            };

            let content = sc.child_text_ci("SceneContent").unwrap_or_default();
            let parsed_wc = sc
                .child_text_ci("WordCount")
                .and_then(|s| s.trim().parse::<usize>().ok());
            let word_count = parsed_wc.unwrap_or_else(|| content.split_whitespace().count());

            let status = sc
                .child_text_ci("Status")
                .map(|s| SceneStatus::from_yw7_str(&s))
                .unwrap_or_default();

            project.scenes.push(SceneCard {
                id: sc.child_text_ci("ID").unwrap_or_default(),
                title: sc.child_text_ci("Title").unwrap_or_default(),
                description: sc.child_text_ci("Desc").unwrap_or_default(),
                content,
                pov_character_id,
                status,
                word_count,
                word_target: sc
                    .child_text_ci("WordTarget")
                    .and_then(|s| parse_optional_usize(&s)),
                goal: sc.child_text_ci("Goal").unwrap_or_default(),
                conflict: sc.child_text_ci("Conflict").unwrap_or_default(),
                outcome: sc.child_text_ci("Outcome").unwrap_or_default(),
                notes: sc.child_text_ci("Notes").unwrap_or_default(),
                tags: split_tags(sc.child_text_ci("Tags").as_deref()),
                character_ids,
                location_ids,
                item_ids,
                day: non_empty_opt(sc.child_text_ci("Day")),
                hour: non_empty_opt(sc.child_text_ci("Hour")),
                minute: non_empty_opt(sc.child_text_ci("Minute")),
            });
        }
    }

    if let Some(chaps_el) = root.child_ci("CHAPTERS") {
        for chap in chaps_el.children_ci("CHAPTER") {
            let scene_ids: Vec<String> = chap
                .child_ci("Scenes")
                .map(|s| {
                    s.children_ci("ScID")
                        .into_iter()
                        .map(|n| n.text.trim().to_string())
                        .filter(|id| !id.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let chapter_type = chap
                .child_text_ci("ChapterType")
                .or_else(|| chap.child_text_ci("Type"))
                .unwrap_or_else(|| "0".to_string());
            let is_unused = chap
                .child_text_ci("Unused")
                .map(|v| parse_yw7_bool(&v))
                .unwrap_or(false);

            project.chapters.push(ChapterSheet {
                id: chap.child_text_ci("ID").unwrap_or_default(),
                title: chap.child_text_ci("Title").unwrap_or_default(),
                description: chap.child_text_ci("Desc").unwrap_or_default(),
                chapter_type,
                is_unused,
                scene_ids,
            });
        }
    }

    Ok(project)
}

/// Exports a [`CastBookProject`] as a safely escaped, well-formed `.yw7` XML 1.0 document.
pub fn export_yw7_xml(project: &CastBookProject) -> Result<String> {
    let mut xml = String::with_capacity(4096);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str("<YWRITER7>\n");

    // PROJECT metadata
    xml.push_str("  <PROJECT>\n");
    push_tag(&mut xml, 4, "Ver", "7");
    push_tag(&mut xml, 4, "Title", &project.title);
    push_tag(&mut xml, 4, "AuthorName", &project.author);
    if !project.author_bio.is_empty() {
        push_tag(&mut xml, 4, "Bio", &project.author_bio);
    }
    if !project.description.is_empty() {
        push_tag(&mut xml, 4, "Desc", &project.description);
    }
    if let Some(wt) = project.word_target {
        push_tag(&mut xml, 4, "WordTarget", &wt.to_string());
    }
    xml.push_str("  </PROJECT>\n");

    // LOCATIONS
    xml.push_str("  <LOCATIONS>\n");
    for loc in &project.locations {
        xml.push_str("    <LOCATION>\n");
        push_tag(&mut xml, 6, "ID", &loc.id);
        push_tag(&mut xml, 6, "Title", &loc.name);
        if !loc.aka.is_empty() {
            push_tag(&mut xml, 6, "AKA", &loc.aka);
        }
        if !loc.description.is_empty() {
            push_tag(&mut xml, 6, "Desc", &loc.description);
        }
        if !loc.tags.is_empty() {
            push_tag(&mut xml, 6, "Tags", &loc.tags.join(";"));
        }
        xml.push_str("    </LOCATION>\n");
    }
    xml.push_str("  </LOCATIONS>\n");

    // ITEMS
    xml.push_str("  <ITEMS>\n");
    for item in &project.items {
        xml.push_str("    <ITEM>\n");
        push_tag(&mut xml, 6, "ID", &item.id);
        push_tag(&mut xml, 6, "Title", &item.name);
        if !item.aka.is_empty() {
            push_tag(&mut xml, 6, "AKA", &item.aka);
        }
        if !item.description.is_empty() {
            push_tag(&mut xml, 6, "Desc", &item.description);
        }
        if !item.tags.is_empty() {
            push_tag(&mut xml, 6, "Tags", &item.tags.join(";"));
        }
        xml.push_str("    </ITEM>\n");
    }
    xml.push_str("  </ITEMS>\n");

    // CHARACTERS
    xml.push_str("  <CHARACTERS>\n");
    for ch in &project.characters {
        xml.push_str("    <CHARACTER>\n");
        push_tag(&mut xml, 6, "ID", &ch.id);
        push_tag(&mut xml, 6, "Title", &ch.name);
        if !ch.full_name.is_empty() {
            push_tag(&mut xml, 6, "FullName", &ch.full_name);
        }
        if !ch.aka.is_empty() {
            push_tag(&mut xml, 6, "AKA", &ch.aka);
        }
        if !ch.description.is_empty() {
            push_tag(&mut xml, 6, "Desc", &ch.description);
        }
        if !ch.bio.is_empty() {
            push_tag(&mut xml, 6, "Bio", &ch.bio);
        }
        if !ch.goals.is_empty() {
            push_tag(&mut xml, 6, "Goals", &ch.goals);
        }
        if !ch.notes.is_empty() {
            push_tag(&mut xml, 6, "Notes", &ch.notes);
        }
        if !ch.tags.is_empty() {
            push_tag(&mut xml, 6, "Tags", &ch.tags.join(";"));
        }
        if ch.is_major {
            push_tag(&mut xml, 6, "Major", "-1");
        }
        xml.push_str("    </CHARACTER>\n");
    }
    xml.push_str("  </CHARACTERS>\n");

    // SCENES
    xml.push_str("  <SCENES>\n");
    for sc in &project.scenes {
        xml.push_str("    <SCENE>\n");
        push_tag(&mut xml, 6, "ID", &sc.id);
        push_tag(&mut xml, 6, "Title", &sc.title);
        if !sc.description.is_empty() {
            push_tag(&mut xml, 6, "Desc", &sc.description);
        }
        push_tag(&mut xml, 6, "Status", sc.status.yw7_code());
        let wc = {
            let live = sc.computed_word_count();
            if live > 0 {
                live
            } else {
                sc.word_count
            }
        };
        push_tag(&mut xml, 6, "WordCount", &wc.to_string());
        if let Some(wt) = sc.word_target {
            push_tag(&mut xml, 6, "WordTarget", &wt.to_string());
        }
        if !sc.goal.is_empty() {
            push_tag(&mut xml, 6, "Goal", &sc.goal);
        }
        if !sc.conflict.is_empty() {
            push_tag(&mut xml, 6, "Conflict", &sc.conflict);
        }
        if !sc.outcome.is_empty() {
            push_tag(&mut xml, 6, "Outcome", &sc.outcome);
        }
        if !sc.notes.is_empty() {
            push_tag(&mut xml, 6, "Notes", &sc.notes);
        }
        if !sc.tags.is_empty() {
            push_tag(&mut xml, 6, "Tags", &sc.tags.join(";"));
        }
        if let Some(ref day) = sc.day {
            push_tag(&mut xml, 6, "Day", day);
        }
        if let Some(ref hour) = sc.hour {
            push_tag(&mut xml, 6, "Hour", hour);
        }
        if let Some(ref minute) = sc.minute {
            push_tag(&mut xml, 6, "Minute", minute);
        }

        // Preserve exact POV semantics while also ordering POV first in <Characters> for yWriter 7 compatibility.
        let mut ordered_chars = Vec::new();
        match &sc.pov_character_id {
            Some(pov) if !pov.is_empty() => {
                push_tag(&mut xml, 6, "PovID", pov);
                ordered_chars.push(pov.clone());
                for cid in &sc.character_ids {
                    if cid != pov && !ordered_chars.contains(cid) {
                        ordered_chars.push(cid.clone());
                    }
                }
            }
            _ => {
                if !sc.character_ids.is_empty() {
                    push_tag(&mut xml, 6, "PovID", "__NONE__");
                }
                for cid in &sc.character_ids {
                    if !ordered_chars.contains(cid) {
                        ordered_chars.push(cid.clone());
                    }
                }
            }
        }
        if !ordered_chars.is_empty() {
            xml.push_str("      <Characters>\n");
            for cid in &ordered_chars {
                push_tag(&mut xml, 8, "CharID", cid);
            }
            xml.push_str("      </Characters>\n");
        }
        if !sc.location_ids.is_empty() {
            xml.push_str("      <Locations>\n");
            for lid in &sc.location_ids {
                push_tag(&mut xml, 8, "LocID", lid);
            }
            xml.push_str("      </Locations>\n");
        }
        if !sc.item_ids.is_empty() {
            xml.push_str("      <Items>\n");
            for iid in &sc.item_ids {
                push_tag(&mut xml, 8, "ItemID", iid);
            }
            xml.push_str("      </Items>\n");
        }
        push_tag(&mut xml, 6, "SceneContent", &sc.content);
        xml.push_str("    </SCENE>\n");
    }
    xml.push_str("  </SCENES>\n");

    // CHAPTERS
    xml.push_str("  <CHAPTERS>\n");
    for chap in &project.chapters {
        xml.push_str("    <CHAPTER>\n");
        push_tag(&mut xml, 6, "ID", &chap.id);
        push_tag(&mut xml, 6, "Title", &chap.title);
        if !chap.description.is_empty() {
            push_tag(&mut xml, 6, "Desc", &chap.description);
        }
        let ctype = if chap.chapter_type.is_empty() {
            "0"
        } else {
            chap.chapter_type.as_str()
        };
        push_tag(&mut xml, 6, "Type", ctype);
        push_tag(&mut xml, 6, "ChapterType", ctype);
        if chap.is_unused {
            push_tag(&mut xml, 6, "Unused", "-1");
        }
        if !chap.scene_ids.is_empty() {
            xml.push_str("      <Scenes>\n");
            for sid in &chap.scene_ids {
                push_tag(&mut xml, 8, "ScID", sid);
            }
            xml.push_str("      </Scenes>\n");
        }
        xml.push_str("    </CHAPTER>\n");
    }
    xml.push_str("  </CHAPTERS>\n");
    xml.push_str("</YWRITER7>\n");

    validate_well_formed_xml(&xml)?;
    Ok(xml)
}

fn push_tag(out: &mut String, indent: usize, tag: &str, value: &str) {
    for _ in 0..indent {
        out.push(' ');
    }
    out.push('<');
    out.push_str(tag);
    out.push('>');
    out.push_str(&xml_escape(value));
    out.push_str("</");
    out.push_str(tag);
    out.push_str(">\n");
}

fn parse_yw7_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "-1" | "1" | "true" | "yes"
    )
}

fn parse_optional_usize(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        None
    } else {
        trimmed.parse::<usize>().ok()
    }
}

fn non_empty_opt(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let t = s.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    })
}

fn split_tags(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw else {
        return Vec::new();
    };
    s.split([';', ','])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(ToString::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal hardened pure-Rust XML DOM parser (XXE-free, depth-bounded)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct XmlNode {
    name: String,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn child_ci(&self, name: &str) -> Option<&XmlNode> {
        self.children
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }

    fn children_ci(&self, name: &str) -> Vec<&XmlNode> {
        self.children
            .iter()
            .filter(|c| c.name.eq_ignore_ascii_case(name))
            .collect()
    }

    fn child_text_ci(&self, name: &str) -> Option<String> {
        self.child_ci(name).map(|c| c.text.clone())
    }
}

fn parse_xml_document(xml: &str) -> Result<XmlNode> {
    let bytes = xml.as_bytes();
    let mut pos = if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        3
    } else {
        0
    };
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;

    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&xml_unescape(&xml[start..pos]));
            }
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            let end = find_subslice(&bytes[pos + 4..], b"-->")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML comment".into()))?;
            pos = pos + 4 + end + 3;
            continue;
        }
        if bytes[pos..].starts_with(b"<![CDATA[") {
            let end = find_subslice(&bytes[pos + 9..], b"]]>")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML CDATA".into()))?;
            let cdata = &xml[pos + 9..pos + 9 + end];
            if let Some(top) = stack.last_mut() {
                top.text.push_str(cdata);
            }
            pos = pos + 9 + end + 3;
            continue;
        }
        if bytes[pos..].starts_with(b"<?") {
            let end = find_subslice(&bytes[pos + 2..], b"?>")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML PI".into()))?;
            pos = pos + 2 + end + 2;
            continue;
        }
        if bytes[pos..].starts_with(b"<!") {
            // validate_well_formed_xml already rejected <!ENTITY; safely skip DOCTYPE header.
            let end = find_doctype_end_local(bytes, pos + 2)?;
            pos = end + 1;
            continue;
        }

        let end = find_tag_end_local(bytes, pos + 1)?;
        let raw_tag = xml[pos + 1..end].trim();
        pos = end + 1;

        if let Some(closing) = raw_tag.strip_prefix('/') {
            let close_name = closing.trim();
            let node = stack.pop().ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("unexpected closing tag '</{close_name}>'"))
            })?;
            if node.name != close_name {
                return Err(HeyHoError::InvalidFormat(format!(
                    "mismatched closing tag '</{close_name}>' for '<{}>'",
                    node.name
                )));
            }
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else {
                root = Some(node);
            }
        } else {
            let self_closing = raw_tag.ends_with('/');
            let inner = if self_closing {
                raw_tag[..raw_tag.len() - 1].trim()
            } else {
                raw_tag
            };
            let name_end = inner
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(inner.len());
            let name = inner[..name_end].to_string();
            let node = XmlNode {
                name,
                text: String::new(),
                children: Vec::new(),
            };
            if self_closing {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            } else {
                if stack.len() >= MAX_XML_NESTING_DEPTH {
                    return Err(HeyHoError::SecurityViolation(
                        "XML nesting depth limit exceeded in CastBook parser".into(),
                    ));
                }
                stack.push(node);
            }
        }
    }

    root.ok_or_else(|| HeyHoError::InvalidFormat("empty XML document".into()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_tag_end_local(bytes: &[u8], mut i: usize) -> Result<usize> {
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Ok(i),
            None => {}
        }
        i += 1;
    }
    Err(HeyHoError::InvalidFormat("unterminated XML tag".into()))
}

fn find_doctype_end_local(bytes: &[u8], mut i: usize) -> Result<usize> {
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'[' => depth += 1,
            None if b == b']' => depth = depth.saturating_sub(1),
            None if b == b'>' && depth == 0 => return Ok(i),
            None => {}
        }
        i += 1;
    }
    Err(HeyHoError::InvalidFormat("unterminated DOCTYPE".into()))
}

/// Returns a summary map of scene counts grouped by status label.
#[must_use]
pub fn scene_status_breakdown(project: &CastBookProject) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for scene in &project.scenes {
        *map.entry(scene.status.label().to_string()).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_castbook() -> CastBookProject {
        CastBookProject {
            title: "The Meridian Codex <Draft & Notes>".into(),
            author: "A. Lindqvist".into(),
            author_bio: "Speculative fiction novelist & historian.".into(),
            description: "A cartographer uncovers a vanished archipelago.".into(),
            word_target: Some(85_000),
            characters: vec![
                CharacterSheet {
                    id: "1".into(),
                    name: "Mara".into(),
                    full_name: "Mara Solis".into(),
                    aka: "The Glass Navigator".into(),
                    description: "Observant marine cartographer".into(),
                    bio: "Trained in Lisbon's tidal archives.".into(),
                    goals: "Chart the lost 7th meridian.".into(),
                    notes: "Carries a brass astrolabe & ink vial.".into(),
                    tags: vec!["protagonist".into(), "navigator".into()],
                    is_major: true,
                },
                CharacterSheet {
                    id: "2".into(),
                    name: "Dorian".into(),
                    full_name: "Dorian Vance".into(),
                    aka: "Archivist".into(),
                    description: "Skeptical royal clerk".into(),
                    bio: "Guards restricted sea charts.".into(),
                    goals: "Prevent maritime panic.".into(),
                    notes: "Fears open water.".into(),
                    tags: vec!["foil".into()],
                    is_major: false,
                },
            ],
            locations: vec![LocationSheet {
                id: "10".into(),
                name: "Tidal Archive".into(),
                aka: "The Vault of Charts".into(),
                description: "Salt-scented limestone hall overlooking the bay.".into(),
                tags: vec!["harbour".into(), "interior".into()],
            }],
            items: vec![ItemSheet {
                id: "20".into(),
                name: "Brass Astrolabe".into(),
                aka: "Sun-Ring".into(),
                description: "Engraved with an extra star constellation.".into(),
                tags: vec!["artefact".into()],
            }],
            scenes: vec![
                SceneCard {
                    id: "100".into(),
                    title: "Salt & Ink".into(),
                    description: "Mara discovers the hidden map fold.".into(),
                    content: "Mara spread the vellum under the lantern & traced <the seam>.".into(),
                    pov_character_id: Some("1".into()),
                    status: SceneStatus::Draft,
                    word_count: 11,
                    word_target: Some(1_500),
                    goal: "Inspect the newly auctioned portolan chart.".into(),
                    conflict: "Dorian demands she lock the vault at dusk.".into(),
                    outcome: "She copies the cipher before the shutters fall.".into(),
                    notes: "Foreshadow the northern lighthouse.".into(),
                    tags: vec!["opening".into(), "inciting".into()],
                    character_ids: vec!["1".into(), "2".into()],
                    location_ids: vec!["10".into()],
                    item_ids: vec!["20".into()],
                    day: Some("1".into()),
                    hour: Some("18".into()),
                    minute: Some("45".into()),
                },
                SceneCard {
                    id: "101".into(),
                    title: "Harbour Fog".into(),
                    description: "Departure at low tide.".into(),
                    content: "Lanterns bobbed along the stone pier as the hull creaked.".into(),
                    pov_character_id: None,
                    status: SceneStatus::FirstEdit,
                    word_count: 10,
                    word_target: Some(2_000),
                    goal: "Board the courier sloop unseen.".into(),
                    conflict: "Harbour patrol checks manifests.".into(),
                    outcome: "Cleared with forged ink seal.".into(),
                    notes: String::new(),
                    tags: vec!["departure".into()],
                    character_ids: vec!["2".into()],
                    location_ids: vec!["10".into()],
                    item_ids: Vec::new(),
                    day: Some("2".into()),
                    hour: Some("05".into()),
                    minute: Some("15".into()),
                },
            ],
            chapters: vec![ChapterSheet {
                id: "1".into(),
                title: "Chapter 1: The Seventh Seam".into(),
                description: "Discovery and hasty escape.".into(),
                chapter_type: "0".into(),
                is_unused: false,
                scene_ids: vec!["100".into(), "101".into()],
            }],
        }
    }

    #[test]
    fn yw7_xml_roundtrip_preserves_all_entities_pov_targets_and_escaping() {
        let proj = sample_castbook();
        let xml = export_yw7_xml(&proj).unwrap();
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&lt;Draft &amp; Notes&gt;"));
        assert!(xml.contains("<WordTarget>85000</WordTarget>"));

        let reparsed = import_yw7_xml(&xml).unwrap();
        assert_eq!(reparsed, proj);
        assert_eq!(reparsed.scenes_for_chapter("1").len(), 2);
        assert_eq!(
            reparsed.find_character("1").unwrap().full_name,
            "Mara Solis"
        );
        assert_eq!(reparsed.find_location("10").unwrap().name, "Tidal Archive");
        assert_eq!(reparsed.find_item("20").unwrap().name, "Brass Astrolabe");
        assert_eq!(reparsed.total_word_count(), 21);

        let breakdown = scene_status_breakdown(&reparsed);
        assert_eq!(breakdown.get("Draft"), Some(&1));
        assert_eq!(breakdown.get("1st Edit"), Some(&1));

        let md = reparsed.to_markdown();
        assert!(md.contains("## Chapter 1: The Seventh Seam"));
        assert!(md.contains("Mara spread the vellum"));
    }

    #[test]
    fn imports_external_yw7_with_cdata_and_implicit_first_char_pov() {
        let external = r#"<?xml version="1.0" encoding="utf-8"?>
<YWRITER7>
  <PROJECT>
    <Title>External Novel</Title>
    <AuthorName>J. Author</AuthorName>
  </PROJECT>
  <CHARACTERS>
    <CHARACTER>
      <ID>7</ID>
      <Title>Nora</Title>
      <Major>1</Major>
    </CHARACTER>
  </CHARACTERS>
  <SCENES>
    <SCENE>
      <ID>42</ID>
      <Title>Storm</Title>
      <Status>5</Status>
      <Goal>Reach shelter</Goal>
      <Conflict>Bridge washed out</Conflict>
      <Outcome>Crosses by rope</Outcome>
      <Characters><CharID>7</CharID></Characters>
      <SceneContent><![CDATA[Rain hit <hard> & fast.]]></SceneContent>
    </SCENE>
  </SCENES>
  <CHAPTERS>
    <CHAPTER>
      <ID>1</ID>
      <Title>Act I</Title>
      <Scenes><ScID>42</ScID></Scenes>
    </CHAPTER>
  </CHAPTERS>
</YWRITER7>"#;

        let parsed = import_yw7_xml(external).unwrap();
        assert_eq!(parsed.title, "External Novel");
        assert!(parsed.characters[0].is_major);
        assert_eq!(parsed.scenes[0].pov_character_id.as_deref(), Some("7"));
        assert_eq!(parsed.scenes[0].status, SceneStatus::Done);
        assert_eq!(parsed.scenes[0].content, "Rain hit <hard> & fast.");
        assert_eq!(parsed.scenes[0].word_count, 5);
    }

    #[test]
    fn blocks_xxe_entity_injection_and_excessive_nesting() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE YWRITER7 [<!ENTITY leak SYSTEM "file:///etc/passwd">]>
<YWRITER7><PROJECT><Title>&leak;</Title></PROJECT></YWRITER7>"#;
        let err = import_yw7_xml(xxe).unwrap_err();
        assert!(matches!(err, HeyHoError::SecurityViolation(_)));

        // Excessive nesting depth must be rejected cleanly
        let mut deep = String::from("<YWRITER7>");
        for _ in 0..70 {
            deep.push_str("<A>");
        }
        for _ in 0..70 {
            deep.push_str("</A>");
        }
        deep.push_str("</YWRITER7>");
        let err = import_yw7_xml(&deep).unwrap_err();
        assert!(matches!(err, HeyHoError::SecurityViolation(_)));

        // Wrong root element rejected
        assert!(matches!(
            import_yw7_xml("<OTHER><PROJECT/></OTHER>"),
            Err(HeyHoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn atomic_disk_save_and_load_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("heyho_castbook_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("novel.yw7");

        let proj = sample_castbook();
        proj.save_yw7(&path).unwrap();
        let loaded = CastBookProject::load_yw7(&path).unwrap();
        assert_eq!(loaded, proj);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_empty_project_custom_status_and_unused_chapters() {
        let mut proj = CastBookProject::new("Empty & Custom", "Author");
        proj.scenes.push(SceneCard {
            id: "s1".into(),
            title: "Cut Scene".into(),
            content: "Deleted scene prose.".into(),
            status: SceneStatus::Custom("Copyedit".into()),
            word_count: 3,
            ..SceneCard::default()
        });
        proj.chapters.push(ChapterSheet {
            id: "c_unused".into(),
            title: "Cut Chapter".into(),
            description: String::new(),
            chapter_type: "3".into(),
            is_unused: true,
            scene_ids: vec!["s1".into()],
        });

        let xml = export_yw7_xml(&proj).unwrap();
        let reparsed = import_yw7_xml(&xml).unwrap();
        assert_eq!(
            reparsed.scenes[0].status,
            SceneStatus::Custom("Copyedit".into())
        );
        assert!(reparsed.chapters[0].is_unused);
        // Unused chapters are excluded from compiled Markdown
        assert!(!reparsed.to_markdown().contains("Cut Chapter"));

        let blank = CastBookProject::new("Blank", "");
        let blank_xml = export_yw7_xml(&blank).unwrap();
        assert_eq!(import_yw7_xml(&blank_xml).unwrap(), blank);
    }
}
