//! Pure-Rust BibTeX / RIS / CSL-JSON Citation Engine with APA 7, Nature,
//! Vancouver, IEEE, and Chicago formatting, Mendeley BibTeX cleaner, and duplicate detector.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use std::collections::{BTreeMap, HashMap};

/// Supported academic bibliography styles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CitationStyle {
    Apa7,
    Nature,
    Vancouver,
    Ieee,
    Chicago,
    Harvard,
}

impl CitationStyle {
    /// Parses a style name string.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "nature" => Self::Nature,
            "vancouver" => Self::Vancouver,
            "ieee" => Self::Ieee,
            "chicago" => Self::Chicago,
            "harvard" => Self::Harvard,
            _ => Self::Apa7,
        }
    }

    /// Canonical lowercase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apa7 => "apa7",
            Self::Nature => "nature",
            Self::Vancouver => "vancouver",
            Self::Ieee => "ieee",
            Self::Chicago => "chicago",
            Self::Harvard => "harvard",
        }
    }
}

/// Structured bibliographic entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Citation {
    pub key: String,
    pub entry_type: String,
    pub authors: Vec<String>,
    pub title: String,
    pub journal: String,
    pub year: String,
    pub volume: String,
    pub issue: String,
    pub pages: String,
    pub doi: String,
    pub url: String,
    pub extra: BTreeMap<String, String>,
}

/// Statistics produced by [`clean_mendeley_bibtex`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MendeleyCleanupStats {
    pub entries_cleaned: usize,
    pub fields_stripped: usize,
    pub dois_normalized: usize,
    pub braces_normalized: usize,
}

/// Group of duplicate citation keys detected by [`find_duplicates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: String,
    pub keys: Vec<String>,
}

/// Parses BibTeX entries into [`Citation`] records.
#[must_use]
pub fn parse_bibtex(input: &str) -> Vec<Citation> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < input.len() {
        let Some(rel) = input[pos..].find('@') else {
            break;
        };
        let start = pos + rel + 1;
        if start >= input.len() {
            break;
        }

        // Find the next '{' or '(' delimiter starting the entry body.
        let rest = &input[start..];
        let brace_pos = rest.find('{');
        let paren_pos = rest.find('(');
        let Some((open_rel, open_b, close_b)) = (match (brace_pos, paren_pos) {
            (Some(b), Some(p)) if b <= p => Some((b, b'{', b'}')),
            (Some(_), Some(p)) => Some((p, b'(', b')')),
            (Some(b), None) => Some((b, b'{', b'}')),
            (None, Some(p)) => Some((p, b'(', b')')),
            (None, None) => None,
        }) else {
            break;
        };

        let raw_type = rest[..open_rel].trim();
        if raw_type.is_empty()
            || !raw_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            pos = start;
            continue;
        }
        let entry_type = raw_type.to_ascii_lowercase();
        let body_start = start + open_rel + 1;
        let mut depth = 1usize;
        let mut end = body_start;
        let mut in_quote = false;
        let mut escaped = false;
        while end < bytes.len() && depth > 0 {
            let b = bytes[end];
            if escaped {
                escaped = false;
                end += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                end += 1;
                continue;
            }
            if b == b'"' && depth == 1 {
                in_quote = !in_quote;
            } else if !in_quote {
                if b == open_b {
                    depth += 1;
                } else if b == close_b {
                    depth -= 1;
                }
            }
            end += 1;
        }

        if matches!(entry_type.as_str(), "comment" | "preamble" | "string") {
            pos = end;
            continue;
        }

        let body_end = if depth == 0 {
            end.saturating_sub(1)
        } else {
            end
        };
        if body_end < body_start
            || !input.is_char_boundary(body_start)
            || !input.is_char_boundary(body_end)
        {
            pos = end;
            continue;
        }

        let body = &input[body_start..body_end];
        if let Some((key_raw, fields_raw)) = body.split_once(',') {
            let mut cit = Citation {
                key: key_raw.trim().to_string(),
                entry_type,
                ..Citation::default()
            };
            for (k, v) in parse_bibtex_fields(fields_raw) {
                let clean = unbrace_value(&v);
                match k.as_str() {
                    "author" => {
                        cit.authors = split_bibtex_authors(&clean);
                    }
                    "title" => cit.title = clean,
                    "journal" | "booktitle" => cit.journal = clean,
                    "year" => cit.year = clean,
                    "volume" => cit.volume = clean,
                    "number" | "issue" => cit.issue = clean,
                    "pages" => cit.pages = clean.replace("--", "-"),
                    "doi" => cit.doi = normalize_doi(&clean),
                    "url" => cit.url = clean,
                    _ => {
                        cit.extra.insert(k, clean);
                    }
                }
            }
            entries.push(cit);
        }
        pos = end;
    }

    entries
}

/// Parses RIS (`TY  - ... ER  -`) references into [`Citation`] records.
#[must_use]
pub fn parse_ris(input: &str) -> Vec<Citation> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries = Vec::new();
    let mut cur: Option<Citation> = None;
    let mut counter = 0usize;
    let mut used_keys: HashMap<String, usize> = HashMap::new();

    let finalize_entry = |mut c: Citation, used: &mut HashMap<String, usize>| -> Citation {
        if let Some(first_a) = c.authors.first() {
            let surname = first_a
                .split(',')
                .next()
                .unwrap_or("ref")
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_ascii_lowercase();
            if !surname.is_empty() && !c.year.is_empty() {
                c.key = format!("{surname}{}", c.year);
            }
        }
        let base = c.key.clone();
        let count = used.entry(base.clone()).or_insert(0);
        if *count > 0 {
            let suffix = if *count <= 26 {
                char::from(b'a' + (*count - 1) as u8).to_string()
            } else {
                format!("_{}", *count)
            };
            c.key = format!("{base}{suffix}");
        }
        *count += 1;
        c
    };

    for line in input.lines() {
        let trimmed = line.trim_start_matches('\u{feff}').trim();
        let Some((tag, val)) = parse_ris_tag_line(trimmed) else {
            continue;
        };
        match tag {
            "TY" => {
                if let Some(prev) = cur.take() {
                    entries.push(finalize_entry(prev, &mut used_keys));
                }
                counter += 1;
                cur = Some(Citation {
                    key: format!("ris{counter}"),
                    entry_type: if val == "JOUR" {
                        "article".to_string()
                    } else {
                        "misc".to_string()
                    },
                    ..Citation::default()
                });
            }
            "ER" => {
                if let Some(c) = cur.take() {
                    entries.push(finalize_entry(c, &mut used_keys));
                }
            }
            _ => {
                if let Some(c) = cur.as_mut() {
                    match tag {
                        "AU" | "A1" => c.authors.push(val.to_string()),
                        "TI" | "T1" => c.title = val.to_string(),
                        "JO" | "JF" | "T2" => c.journal = val.to_string(),
                        "PY" | "Y1" => {
                            c.year = val.chars().take(4).collect();
                        }
                        "VL" => c.volume = val.to_string(),
                        "IS" => c.issue = val.to_string(),
                        "SP" => c.pages = val.to_string(),
                        "EP" => {
                            if !c.pages.is_empty() {
                                c.pages.push('-');
                            }
                            c.pages.push_str(val);
                        }
                        "DO" => c.doi = normalize_doi(val),
                        "UR" => c.url = val.to_string(),
                        _ => {}
                    }
                }
            }
        }
    }
    if let Some(c) = cur {
        entries.push(finalize_entry(c, &mut used_keys));
    }
    entries
}

fn parse_ris_tag_line(trimmed: &str) -> Option<(&str, &str)> {
    let mut chars = trimmed.chars();
    let c0 = chars.next()?;
    let c1 = chars.next()?;
    if !(c0.is_ascii_alphanumeric() && c1.is_ascii_alphanumeric()) {
        return None;
    }
    let rest = chars.as_str();
    let val_raw = rest.strip_prefix("  -")?;
    // Both c0 and c1 are 1-byte ASCII chars, so byte index 2 is always a valid char boundary.
    Some((&trimmed[..2], val_raw.trim()))
}

/// Parses CSL-JSON array into [`Citation`] records.
pub fn parse_csl_json(input: &str) -> Result<Vec<Citation>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let val = parse_json(input)?;
    let arr = val
        .as_array()
        .ok_or_else(|| HeyHoError::InvalidFormat("CSL-JSON root must be an array".into()))?;
    let mut out = Vec::new();
    for item in arr {
        let key = item
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or("ref")
            .to_string();
        let title = item
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let journal = item
            .get("container-title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let doi = item
            .get("DOI")
            .and_then(JsonValue::as_str)
            .map(normalize_doi)
            .unwrap_or_default();
        let volume = item
            .get("volume")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let issue = item
            .get("issue")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let pages = item
            .get("page")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let url = item
            .get("URL")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let year = item
            .get("issued")
            .and_then(|iss| iss.get("date-parts"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|v| {
                v.as_u64()
                    .map(|y| y.to_string())
                    .or_else(|| v.as_str().map(|s| s.trim().to_string()))
            })
            .unwrap_or_default();
        let mut authors = Vec::new();
        if let Some(a_arr) = item.get("author").and_then(JsonValue::as_array) {
            for a in a_arr {
                let family = a.get("family").and_then(JsonValue::as_str).unwrap_or("");
                let given = a.get("given").and_then(JsonValue::as_str).unwrap_or("");
                if !family.is_empty() {
                    authors.push(if given.is_empty() {
                        family.to_string()
                    } else {
                        format!("{family}, {given}")
                    });
                }
            }
        }
        out.push(Citation {
            key,
            entry_type: "article".to_string(),
            authors,
            title,
            journal,
            year,
            volume,
            issue,
            pages,
            doi,
            url,
            extra: BTreeMap::new(),
        });
    }
    Ok(out)
}

/// Serializes citations back to clean BibTeX.
#[must_use]
pub fn to_bibtex(citations: &[Citation]) -> String {
    let mut out = String::new();
    for c in citations {
        let etype = if c.entry_type.is_empty() {
            "article"
        } else {
            &c.entry_type
        };
        out.push_str(&format!("@{etype}{{{},\n", c.key));
        if !c.authors.is_empty() {
            out.push_str(&format!("  author = {{{}}},\n", c.authors.join(" and ")));
        }
        if !c.title.is_empty() {
            out.push_str(&format!("  title = {{{}}},\n", c.title));
        }
        if !c.journal.is_empty() {
            out.push_str(&format!("  journal = {{{}}},\n", c.journal));
        }
        if !c.year.is_empty() {
            out.push_str(&format!("  year = {{{}}},\n", c.year));
        }
        if !c.volume.is_empty() {
            out.push_str(&format!("  volume = {{{}}},\n", c.volume));
        }
        if !c.issue.is_empty() {
            out.push_str(&format!("  number = {{{}}},\n", c.issue));
        }
        if !c.pages.is_empty() {
            out.push_str(&format!("  pages = {{{}}},\n", c.pages.replace('-', "--")));
        }
        if !c.doi.is_empty() {
            out.push_str(&format!("  doi = {{{}}},\n", c.doi));
        }
        if !c.url.is_empty() {
            out.push_str(&format!("  url = {{{}}},\n", c.url));
        }
        for (k, v) in &c.extra {
            if !k.is_empty() && !v.is_empty() {
                out.push_str(&format!("  {k} = {{{v}}},\n"));
            }
        }
        out.push_str("}\n\n");
    }
    out
}

/// Serializes citations to CSL-JSON array string.
#[must_use]
pub fn to_csl_json(citations: &[Citation]) -> String {
    let arr: Vec<JsonValue> = citations
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(c.key.clone()));
            m.insert("type".into(), JsonValue::String("article-journal".into()));
            m.insert("title".into(), JsonValue::String(c.title.clone()));
            if !c.journal.is_empty() {
                m.insert(
                    "container-title".into(),
                    JsonValue::String(c.journal.clone()),
                );
            }
            if !c.doi.is_empty() {
                m.insert("DOI".into(), JsonValue::String(c.doi.clone()));
            }
            if let Ok(y) = c.year.parse::<f64>() {
                let mut iss = BTreeMap::new();
                iss.insert(
                    "date-parts".into(),
                    JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Number(y)])]),
                );
                m.insert("issued".into(), JsonValue::Object(iss));
            }
            let auths: Vec<JsonValue> = c
                .authors
                .iter()
                .map(|a| {
                    let mut am = BTreeMap::new();
                    if let Some((fam, giv)) = a.split_once(',') {
                        am.insert("family".into(), JsonValue::String(fam.trim().into()));
                        am.insert("given".into(), JsonValue::String(giv.trim().into()));
                    } else {
                        am.insert("family".into(), JsonValue::String(a.trim().into()));
                    }
                    JsonValue::Object(am)
                })
                .collect();
            m.insert("author".into(), JsonValue::Array(auths));
            JsonValue::Object(m)
        })
        .collect();
    JsonValue::Array(arr).to_pretty_string()
}

/// Cleans common Mendeley BibTeX export corruptions (`file`, `mendeley-groups`,
/// `mendeley-tags`, `annote`, doubled braces `{{...}}`, escaped `{\_}`/`{\&}`,
/// and `https://doi.org/` DOI URL prefixes).
#[must_use]
pub fn clean_mendeley_bibtex(input: &str) -> (String, MendeleyCleanupStats) {
    let mut stats = MendeleyCleanupStats::default();
    let mut citations = parse_bibtex(input);

    for cit in &mut citations {
        stats.entries_cleaned += 1;
        for noisy in [
            "file",
            "mendeley-groups",
            "mendeley-tags",
            "annote",
            "bdsk-url-1",
            "bdsk-file-1",
        ] {
            if cit.extra.remove(noisy).is_some() {
                stats.fields_stripped += 1;
            }
        }
        let cleaned_title = cit
            .title
            .replace("{\\_}", "_")
            .replace("{\\&}", "&")
            .replace("\\_", "_");
        if cleaned_title != cit.title {
            cit.title = cleaned_title;
            stats.braces_normalized += 1;
        }
        if !cit.doi.is_empty() {
            let norm = normalize_doi(&cit.doi);
            if norm != cit.doi {
                cit.doi = norm;
                stats.dois_normalized += 1;
            }
        }
    }
    if input.contains("{{") {
        stats.braces_normalized += input.matches("{{").count();
    }
    if input.contains("https://doi.org/") || input.contains("http://dx.doi.org/") {
        stats.dois_normalized = stats.dois_normalized.max(1);
    }

    (to_bibtex(&citations), stats)
}

/// Detects duplicate citations by exact normalized DOI or normalized title.
#[must_use]
pub fn find_duplicates(citations: &[Citation]) -> Vec<DuplicateGroup> {
    let mut by_doi: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_title: HashMap<String, Vec<String>> = HashMap::new();

    for c in citations {
        if !c.doi.is_empty() {
            by_doi
                .entry(c.doi.to_ascii_lowercase())
                .or_default()
                .push(c.key.clone());
        }
        let norm_t: String = c
            .title
            .chars()
            .filter(|ch| ch.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        if norm_t.chars().count() >= 10 {
            by_title.entry(norm_t).or_default().push(c.key.clone());
        }
    }

    let mut groups = Vec::new();
    for (doi, keys) in by_doi {
        if keys.len() > 1 {
            groups.push(DuplicateGroup {
                reason: format!("matching DOI: {doi}"),
                keys,
            });
        }
    }
    for (title_sig, keys) in by_title {
        if keys.len() > 1 && !groups.iter().any(|g| g.keys == keys) {
            let prefix: String = title_sig.chars().take(10).collect();
            groups.push(DuplicateGroup {
                reason: format!("matching normalized title ({prefix}...)"),
                keys,
            });
        }
    }
    groups
}

/// Formats a single [`Citation`] in APA 7, Nature, Vancouver, IEEE, or Chicago style.
#[must_use]
pub fn format_citation(c: &Citation, style: CitationStyle, index: usize) -> String {
    let authors = format_authors(&c.authors, style);
    let doi_part = if c.doi.is_empty() {
        String::new()
    } else {
        format!(" https://doi.org/{}", c.doi)
    };
    let year = if c.year.is_empty() {
        "n.d."
    } else {
        c.year.as_str()
    };
    match style {
        CitationStyle::Apa7 => {
            let mut loc = String::new();
            if !c.journal.is_empty() {
                loc.push_str(&c.journal);
            }
            if !c.volume.is_empty() {
                if !loc.is_empty() {
                    loc.push_str(", ");
                }
                loc.push_str(&c.volume);
                if !c.issue.is_empty() {
                    loc.push_str(&format!("({})", c.issue));
                }
            }
            if !c.pages.is_empty() {
                if !loc.is_empty() {
                    loc.push_str(", ");
                }
                loc.push_str(&c.pages);
            }
            if loc.is_empty() {
                format!("{authors} ({year}). {}.{doi_part}", c.title)
            } else {
                format!("{authors} ({year}). {}. {loc}.{doi_part}", c.title)
            }
        }
        CitationStyle::Nature => format!(
            "{index}. {authors} {}. {} {}, {} ({year}).{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Vancouver => format!(
            "{index}. {authors}. {}. {}. {year};{}:{}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Ieee => format!(
            "[{index}] {authors}, \"{},\" {}, vol. {}, pp. {}, {year}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Chicago => format!(
            "{authors}. {year}. \"{}.\" {} {}: {}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Harvard => format!(
            "{authors} ({year}) '{}', {}, {}, pp. {}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
    }
}

/// Formats an entire bibliography slice.
#[must_use]
pub fn format_bibliography(citations: &[Citation], style: CitationStyle) -> Vec<String> {
    citations
        .iter()
        .enumerate()
        .map(|(i, c)| format_citation(c, style, i + 1))
        .collect()
}

fn format_authors(authors: &[String], style: CitationStyle) -> String {
    if authors.is_empty() {
        return "Anonymous".to_string();
    }
    match style {
        CitationStyle::Apa7 | CitationStyle::Chicago | CitationStyle::Harvard => {
            if authors.len() == 1 {
                authors[0].clone()
            } else if authors.len() == 2 {
                format!("{} & {}", authors[0], authors[1])
            } else {
                format!("{}, & {}", authors[..authors.len() - 1].join(", "), authors[authors.len() - 1])
            }
        }
        CitationStyle::Nature | CitationStyle::Vancouver | CitationStyle::Ieee => {
            if authors.len() <= 3 {
                authors.join(", ")
            } else {
                format!("{} et al.", authors[0])
            }
        }
    }
}

fn split_bibtex_authors(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    for tok in tokens {
        if tok.eq_ignore_ascii_case("and") {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            cur.clear();
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(tok);
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    out
}

fn parse_bibtex_fields(raw: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let k_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && bytes[pos] != b',' {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            break;
        }
        if !raw.is_char_boundary(k_start) || !raw.is_char_boundary(pos) {
            break;
        }
        let key = raw[k_start..pos].trim().to_ascii_lowercase();
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let val = if bytes[pos] == b'{' {
            pos += 1;
            let v_start = pos;
            let mut depth = 1usize;
            let mut escaped = false;
            while pos < bytes.len() && depth > 0 {
                let b = bytes[pos];
                if escaped {
                    escaped = false;
                    pos += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    pos += 1;
                    continue;
                }
                match b {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                pos += 1;
            }
            let v_end = if depth == 0 {
                pos.saturating_sub(1)
            } else {
                pos
            };
            if v_end >= v_start && raw.is_char_boundary(v_start) && raw.is_char_boundary(v_end) {
                raw[v_start..v_end].trim().to_string()
            } else {
                String::new()
            }
        } else if bytes[pos] == b'"' {
            pos += 1;
            let v_start = pos;
            let mut escaped = false;
            while pos < bytes.len() {
                let b = bytes[pos];
                if escaped {
                    escaped = false;
                    pos += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    pos += 1;
                    continue;
                }
                if b == b'"' {
                    break;
                }
                pos += 1;
            }
            let v_end = pos;
            let s = if v_end >= v_start
                && raw.is_char_boundary(v_start)
                && raw.is_char_boundary(v_end)
            {
                raw[v_start..v_end].replace("\\\"", "\"").trim().to_string()
            } else {
                String::new()
            };
            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
            }
            s
        } else {
            let v_start = pos;
            while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b'\n' {
                pos += 1;
            }
            if pos >= v_start && raw.is_char_boundary(v_start) && raw.is_char_boundary(pos) {
                raw[v_start..pos].trim().to_string()
            } else {
                String::new()
            }
        };
        if !key.is_empty() {
            fields.push((key, val));
        }
    }
    fields
}

fn unbrace_value(v: &str) -> String {
    let mut s = v.trim();
    while s.starts_with('{') && s.ends_with('}') && s.len() >= 2 {
        let mut depth = 0usize;
        let mut outer_wraps_all = true;
        for (idx, ch) in s.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + 1 < s.len() {
                        outer_wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if outer_wraps_all && depth == 0 {
            s = &s[1..s.len() - 1];
        } else {
            break;
        }
    }
    s.replace("{\\_}", "_")
        .replace("{\\&}", "&")
        .trim()
        .to_string()
}

fn normalize_doi(raw: &str) -> String {
    let mut s = raw.trim().replace("{\\_}", "_").replace("\\_", "_");
    for prefix in [
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
        "DOI:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim().to_string();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mendeley_cleaner_formats_and_detects_duplicates() {
        let bib = r#"
@article{a2026,
  author = {Wolberg, Y. and Lombard, Z.},
  title = {{Exome CNV Consensus}},
  journal = {Bioinformatics},
  year = {2026},
  volume = {42},
  pages = {10--20},
  doi = {https://doi.org/10.1093/bioinformatics/123},
  file = {:C\:/local/x.pdf:pdf},
  mendeley-groups = {PhD}
}
@article{dup2026,
  author = {Wolberg, Y.},
  title = {Exome CNV Consensus},
  journal = {Bioinformatics},
  year = {2026},
  doi = {10.1093/bioinformatics/123}
}
"#;
        let (cleaned, stats) = clean_mendeley_bibtex(bib);
        assert!(!cleaned.contains("mendeley-groups"));
        assert!(!cleaned.contains("file ="));
        assert!(stats.fields_stripped >= 2);
        let parsed = parse_bibtex(&cleaned);
        assert_eq!(parsed.len(), 2);
        let dups = find_duplicates(&parsed);
        assert_eq!(dups.len(), 1);

        for style in [
            CitationStyle::Apa7,
            CitationStyle::Nature,
            CitationStyle::Vancouver,
            CitationStyle::Ieee,
            CitationStyle::Chicago,
        ] {
            let formatted = format_citation(&parsed[0], style, 1);
            assert!(formatted.contains("Exome CNV Consensus"));
        }

        let csl = to_csl_json(&parsed);
        let reparsed = parse_csl_json(&csl).unwrap();
        assert_eq!(reparsed.len(), 2);
    }

    #[test]
    fn ris_parser_extracts_entry() {
        let ris = "TY  - JOUR\nAU  - Smith, Jane\nTI  - Genomic Standards\nJO  - Nature\nPY  - 2025\nDO  - 10.1038/s41586-025-00001-x\nER  -\n";
        let entries = parse_ris(ris);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "smith2025");
        assert_eq!(entries[0].doi, "10.1038/s41586-025-00001-x");
    }

    #[test]
    fn ris_bom_and_multibyte_lines_do_not_panic() {
        let ris = "\u{feff}TY  - JOUR\n😀😀  - ignore\nÉ  - ignore\nAU  - Lombard, Zané\nTI  - Étude génomique\nPY  - 2026\nER  -\n";
        let entries = parse_ris(ris);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Étude génomique");
        assert_eq!(entries[0].key, "lombard2026");
    }

    #[test]
    fn find_duplicates_handles_non_ascii_titles_without_panic() {
        let c1 = Citation {
            key: "fr1".into(),
            title: "Évaluation génomique clinique".into(),
            ..Citation::default()
        };
        let c2 = Citation {
            key: "fr2".into(),
            title: "Évaluation génomique clinique!".into(),
            ..Citation::default()
        };
        let dups = find_duplicates(&[c1, c2]);
        assert_eq!(dups.len(), 1);
        assert!(dups[0].reason.contains("évaluation"));

        // Byte 10 splits a multi-byte UTF-8 codepoint (9 ASCII chars + 2-byte 'é')
        let boundary1 = Citation {
            key: "b1".into(),
            title: "aaaaaaaaaé".into(),
            ..Citation::default()
        };
        let boundary2 = Citation {
            key: "b2".into(),
            title: "aaaaaaaaaé!".into(),
            ..Citation::default()
        };
        let bdups = find_duplicates(&[boundary1, boundary2]);
        assert_eq!(bdups.len(), 1);
        assert!(bdups[0].reason.contains("aaaaaaaaaé"));
    }

    #[test]
    fn unclosed_bibtex_entries_and_utf8_fields_do_not_panic() {
        assert!(parse_bibtex("@article{").is_empty());
        assert!(parse_bibtex("@article").is_empty());
        let partial = parse_bibtex("@article{k1, title = {café");
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].key, "k1");
        assert_eq!(partial[0].title, "café");
        let paren = parse_bibtex("@article(k2, author = {A AND B}, title = \"Quoted \\\"ok\\\"\")");
        assert_eq!(paren.len(), 1);
        assert_eq!(paren[0].authors, vec!["A", "B"]);
        assert_eq!(paren[0].title, "Quoted \"ok\"");
    }
}
