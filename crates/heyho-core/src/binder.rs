//! Multi-file Binder Project (`.heyho` / `project.json` + Draft/Research/Trash
//! + Scrivenings composite + metadata/tags/word-targets).

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::versioning::{RecoveryJournal, SnapshotStore};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Top-level Binder folder category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinderSection {
    Draft,
    Research,
    Trash,
}

impl BinderSection {
    /// Canonical lowercase name and directory folder.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Research => "research",
            Self::Trash => "trash",
        }
    }

    /// Parses a section string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "draft" => Some(Self::Draft),
            "research" => Some(Self::Research),
            "trash" => Some(Self::Trash),
            _ => None,
        }
    }
}

/// One document item tracked inside the Binder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinderItem {
    pub id: String,
    pub title: String,
    pub section: BinderSection,
    pub rel_path: String,
    pub order: usize,
    pub tags: Vec<String>,
    pub word_target: Option<usize>,
    pub status: String,
    pub synopsis: String,
    pub metadata: BTreeMap<String, String>,
}

/// Scrivenings compilation summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriveningsResult {
    pub combined_markdown: String,
    pub included_items: usize,
    pub total_words: usize,
    pub total_word_target: usize,
}

/// Persistent multi-file Binder project.
#[derive(Clone, Debug)]
pub struct BinderProject {
    pub root: PathBuf,
    pub title: String,
    pub author: String,
    pub word_target: Option<usize>,
    pub items: Vec<BinderItem>,
}

impl BinderProject {
    /// Initializes a brand-new Binder project directory with `project.json`,
    /// `draft/`, `research/`, `trash/`, `.heyho/snapshots/`, `.heyho/journal/`,
    /// and a starter `draft/01_chapter.md`.
    pub fn init(root: &Path, title: &str) -> Result<Self> {
        fs::create_dir_all(root.join("draft"))?;
        fs::create_dir_all(root.join("research"))?;
        fs::create_dir_all(root.join("trash"))?;
        fs::create_dir_all(root.join(".heyho/snapshots"))?;
        fs::create_dir_all(root.join(".heyho/journal"))?;

        let mut project = Self {
            root: root.to_path_buf(),
            title: title.to_string(),
            author: String::new(),
            word_target: Some(50_000),
            items: Vec::new(),
        };

        project.add_item(
            "ch01",
            "Chapter 1",
            BinderSection::Draft,
            &format!("# {title}\n\n## Chapter 1\n\nStart writing here.\n"),
            vec!["draft".to_string()],
            Some(2_500),
        )?;
        project.add_item(
            "notes01",
            "Research Notes",
            BinderSection::Research,
            "# Research Notes\n\nKey references and outline points.\n",
            vec!["notes".to_string()],
            None,
        )?;
        project.save()?;
        Ok(project)
    }

    /// Loads an existing Binder project from `root/project.json`.
    pub fn load(root: &Path) -> Result<Self> {
        let raw = fs::read_to_string(root.join("project.json"))?;
        let val = parse_json(&raw)?;
        let title = val
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("Untitled")
            .to_string();
        let author = val
            .get("author")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let word_target = val
            .get("word_target")
            .and_then(JsonValue::as_u64)
            .map(|n| n as usize);

        let mut items = Vec::new();
        if let Some(arr) = val.get("items").and_then(JsonValue::as_array) {
            for entry in arr {
                let id = entry
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .to_string();
                let item_title = entry
                    .get("title")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .to_string();
                let section = entry
                    .get("section")
                    .and_then(JsonValue::as_str)
                    .and_then(BinderSection::parse)
                    .unwrap_or(BinderSection::Draft);
                let rel_path = entry
                    .get("rel_path")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .to_string();
                let order = entry.get("order").and_then(JsonValue::as_u64).unwrap_or(0) as usize;
                let tags = entry
                    .get("tags")
                    .and_then(JsonValue::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(JsonValue::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let item_target = entry
                    .get("word_target")
                    .and_then(JsonValue::as_u64)
                    .map(|n| n as usize);
                let status = entry
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("draft")
                    .to_string();
                let synopsis = entry
                    .get("synopsis")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut metadata = BTreeMap::new();
                if let Some(m) = entry.get("metadata").and_then(JsonValue::as_object) {
                    for (k, v) in m {
                        if let Some(s) = v.as_str() {
                            metadata.insert(k.clone(), s.to_string());
                        }
                    }
                }
                items.push(BinderItem {
                    id,
                    title: item_title,
                    section,
                    rel_path,
                    order,
                    tags,
                    word_target: item_target,
                    status,
                    synopsis,
                    metadata,
                });
            }
        }
        items.sort_by_key(|i| i.order);

        Ok(Self {
            root: root.to_path_buf(),
            title,
            author,
            word_target,
            items,
        })
    }

    /// Atomically persists `project.json`.
    pub fn save(&self) -> Result<()> {
        let mut root_map = BTreeMap::new();
        root_map.insert(
            "schema".to_string(),
            JsonValue::String("heyho-binder-v1".to_string()),
        );
        root_map.insert("title".to_string(), JsonValue::String(self.title.clone()));
        root_map.insert("author".to_string(), JsonValue::String(self.author.clone()));
        if let Some(wt) = self.word_target {
            root_map.insert("word_target".to_string(), JsonValue::Number(wt as f64));
        }

        let json_items: Vec<JsonValue> = self
            .items
            .iter()
            .map(|item| {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsonValue::String(item.id.clone()));
                m.insert("title".to_string(), JsonValue::String(item.title.clone()));
                m.insert(
                    "section".to_string(),
                    JsonValue::String(item.section.as_str().to_string()),
                );
                m.insert(
                    "rel_path".to_string(),
                    JsonValue::String(item.rel_path.clone()),
                );
                m.insert("order".to_string(), JsonValue::Number(item.order as f64));
                m.insert(
                    "tags".to_string(),
                    JsonValue::Array(
                        item.tags
                            .iter()
                            .map(|t| JsonValue::String(t.clone()))
                            .collect(),
                    ),
                );
                if let Some(t) = item.word_target {
                    m.insert("word_target".to_string(), JsonValue::Number(t as f64));
                }
                m.insert("status".to_string(), JsonValue::String(item.status.clone()));
                m.insert(
                    "synopsis".to_string(),
                    JsonValue::String(item.synopsis.clone()),
                );
                let meta_obj: BTreeMap<String, JsonValue> = item
                    .metadata
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                    .collect();
                m.insert("metadata".to_string(), JsonValue::Object(meta_obj));
                JsonValue::Object(m)
            })
            .collect();

        root_map.insert("items".to_string(), JsonValue::Array(json_items));
        let json = JsonValue::Object(root_map).to_pretty_string();
        atomic_write(&self.root.join("project.json"), &json)
    }

    /// Adds a new item to the specified section and atomically writes its Markdown content.
    pub fn add_item(
        &mut self,
        id: &str,
        title: &str,
        section: BinderSection,
        content: &str,
        tags: Vec<String>,
        word_target: Option<usize>,
    ) -> Result<()> {
        let safe_slug: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let rel_path = format!("{}/{safe_slug}.md", section.as_str());
        let full_path = safe_join(&self.root, &rel_path)?;
        atomic_write(&full_path, content)?;

        let order = self.items.len();
        self.items.push(BinderItem {
            id: id.to_string(),
            title: title.to_string(),
            section,
            rel_path,
            order,
            tags,
            word_target,
            status: "draft".to_string(),
            synopsis: String::new(),
            metadata: BTreeMap::new(),
        });
        self.save()
    }

    /// Reads the UTF-8 content of a Binder item safely within the project root.
    pub fn read_item(&self, id: &str) -> Result<String> {
        let item = self
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or_else(|| HeyHoError::NotFound(format!("binder item '{id}' not found")))?;
        let full = safe_join(&self.root, &item.rel_path)?;
        Ok(fs::read_to_string(full)?)
    }

    /// Updates a Binder item's content using crash-recovery journal + atomic write + rolling snapshot.
    pub fn write_item(&self, id: &str, content: &str, snapshot_label: &str) -> Result<()> {
        let item = self
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or_else(|| HeyHoError::NotFound(format!("binder item '{id}' not found")))?;
        let full = safe_join(&self.root, &item.rel_path)?;
        let journal = RecoveryJournal::new(self.root.join(".heyho/journal"))?;
        let tx = journal.begin(&item.rel_path, content.as_bytes())?;
        atomic_write(&full, content)?;
        journal.commit(&tx)?;

        let snaps = SnapshotStore::new(self.root.join(".heyho/snapshots"), 25)?;
        snaps.record(id, snapshot_label, content.as_bytes())?;
        Ok(())
    }

    /// Moves an item into the `trash/` section (non-destructive soft delete).
    pub fn move_to_trash(&mut self, id: &str) -> Result<()> {
        let idx = self
            .items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| HeyHoError::NotFound(format!("binder item '{id}' not found")))?;
        let old_full = safe_join(&self.root, &self.items[idx].rel_path)?;
        let file_name = old_full
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{id}.md"));
        let new_rel = format!("trash/{file_name}");
        let new_full = safe_join(&self.root, &new_rel)?;
        if old_full.exists() {
            let data = fs::read(&old_full)?;
            atomic_write(&new_full, &String::from_utf8_lossy(&data))?;
            let _ = fs::remove_file(&old_full);
        }
        self.items[idx].section = BinderSection::Trash;
        self.items[idx].rel_path = new_rel;
        self.save()
    }

    /// Compiles all `Draft` items in binder order into a single Scrivenings composite document.
    pub fn compile_scrivenings(&self, separator: &str) -> Result<ScriveningsResult> {
        let mut drafts: Vec<&BinderItem> = self
            .items
            .iter()
            .filter(|i| i.section == BinderSection::Draft)
            .collect();
        drafts.sort_by_key(|i| i.order);

        let mut chunks = Vec::with_capacity(drafts.len());
        let mut total_target = 0usize;
        for item in &drafts {
            let text = self.read_item(&item.id)?;
            chunks.push(text.trim_end().to_string());
            total_target += item.word_target.unwrap_or(0);
        }
        let combined = chunks.join(separator);
        let total_words = combined.split_whitespace().count();
        Ok(ScriveningsResult {
            combined_markdown: combined,
            included_items: drafts.len(),
            total_words,
            total_word_target: total_target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn binder_lifecycle_scrivenings_and_trash() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "heyho_binder_{}_{}",
            std::process::id(),
            nanos
        ));
        let mut proj = BinderProject::init(&dir, "Thesis Draft").unwrap();
        proj.add_item(
            "ch02",
            "Chapter 2",
            BinderSection::Draft,
            "## Chapter 2\n\nMethods and validation.",
            vec!["methods".to_string()],
            Some(1_500),
        )
        .unwrap();
        proj.write_item("ch01", "# Thesis Draft\n\nIntro paragraph.", "rev1")
            .unwrap();

        let reloaded = BinderProject::load(&dir).unwrap();
        let scriv = reloaded.compile_scrivenings("\n\n---\n\n").unwrap();
        assert_eq!(scriv.included_items, 2);
        assert!(scriv.combined_markdown.contains("Intro paragraph."));
        assert!(scriv.combined_markdown.contains("Methods and validation."));
        assert_eq!(scriv.total_word_target, 4_000);

        let mut mut_proj = reloaded;
        mut_proj.move_to_trash("ch02").unwrap();
        let scriv2 = mut_proj.compile_scrivenings("\n\n").unwrap();
        assert_eq!(scriv2.included_items, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
