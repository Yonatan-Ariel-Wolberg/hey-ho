//! Pure-Rust Writing Quality & Readability Linter:
//! - Flesch Reading Ease & Flesch-Kincaid Grade Level
//! - Passive voice detector
//! - Sentence wall detector (> max words)
//! - British (`en-GB`) vs American (`en-US`) spelling lock
//! - Terminology consistency audit

use heyho_core::json::JsonValue;
use std::collections::{BTreeMap, HashSet};

/// Target English spelling locale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpellingLocale {
    EnGb,
    EnUs,
}

impl SpellingLocale {
    /// Parses locale name (`gb`, `en-gb`, `uk`, `us`, `en-us`).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "us" | "en-us" | "en_us" | "american" => Self::EnUs,
            _ => Self::EnGb,
        }
    }
}

/// Configuration for [`lint_text`].
#[derive(Clone, Debug)]
pub struct LintConfig {
    pub locale: SpellingLocale,
    pub max_sentence_words: usize,
    pub preferred_terms: Vec<(String, String)>,
}

impl Default for LintConfig {
    fn default() -> Self {
        Self {
            locale: SpellingLocale::EnGb,
            max_sentence_words: 40,
            preferred_terms: Vec::new(),
        }
    }
}

/// Individual writing quality finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintIssue {
    pub category: String,
    pub message: String,
    pub excerpt: String,
}

/// Complete quantitative readability and prose lint report.
#[derive(Clone, Debug)]
pub struct LintReport {
    pub word_count: usize,
    pub sentence_count: usize,
    pub syllable_count: usize,
    pub avg_sentence_words: f64,
    pub flesch_reading_ease: f64,
    pub flesch_kincaid_grade: f64,
    pub passive_count: usize,
    pub sentence_wall_count: usize,
    pub spelling_issue_count: usize,
    pub terminology_issue_count: usize,
    pub issues: Vec<LintIssue>,
}

impl LintReport {
    /// Serializes the lint report to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "word_count".into(),
            JsonValue::Number(self.word_count as f64),
        );
        m.insert(
            "sentence_count".into(),
            JsonValue::Number(self.sentence_count as f64),
        );
        m.insert(
            "syllable_count".into(),
            JsonValue::Number(self.syllable_count as f64),
        );
        m.insert(
            "avg_sentence_words".into(),
            JsonValue::Number(self.avg_sentence_words),
        );
        m.insert(
            "flesch_reading_ease".into(),
            JsonValue::Number(self.flesch_reading_ease),
        );
        m.insert(
            "flesch_kincaid_grade".into(),
            JsonValue::Number(self.flesch_kincaid_grade),
        );
        m.insert(
            "passive_count".into(),
            JsonValue::Number(self.passive_count as f64),
        );
        m.insert(
            "sentence_wall_count".into(),
            JsonValue::Number(self.sentence_wall_count as f64),
        );
        m.insert(
            "spelling_issue_count".into(),
            JsonValue::Number(self.spelling_issue_count as f64),
        );
        m.insert(
            "terminology_issue_count".into(),
            JsonValue::Number(self.terminology_issue_count as f64),
        );
        let issues: Vec<JsonValue> = self
            .issues
            .iter()
            .map(|i| {
                let mut im = BTreeMap::new();
                im.insert("category".into(), JsonValue::String(i.category.clone()));
                im.insert("message".into(), JsonValue::String(i.message.clone()));
                im.insert("excerpt".into(), JsonValue::String(i.excerpt.clone()));
                JsonValue::Object(im)
            })
            .collect();
        m.insert("issues".into(), JsonValue::Array(issues));
        JsonValue::Object(m)
    }
}

const GB_US_PAIRS: &[(&str, &str)] = &[
    ("analyse", "analyze"),
    ("analysed", "analyzed"),
    ("analysing", "analyzing"),
    ("optimise", "optimize"),
    ("optimised", "optimized"),
    ("optimising", "optimizing"),
    ("optimisation", "optimization"),
    ("prioritise", "prioritize"),
    ("prioritised", "prioritized"),
    ("prioritisation", "prioritization"),
    ("characterise", "characterize"),
    ("characterised", "characterized"),
    ("standardise", "standardize"),
    ("standardised", "standardized"),
    ("normalise", "normalize"),
    ("normalised", "normalized"),
    ("normalisation", "normalization"),
    ("visualise", "visualize"),
    ("visualisation", "visualization"),
    ("colour", "color"),
    ("behaviour", "behavior"),
    ("favour", "favor"),
    ("modelling", "modeling"),
    ("labelled", "labeled"),
    ("labelling", "labeling"),
    ("paediatric", "pediatric"),
    ("haematology", "hematology"),
    ("catalogue", "catalog"),
    ("centre", "center"),
    ("metre", "meter"),
    ("programme", "program"),
    ("acknowledgement", "acknowledgment"),
    ("artefact", "artifact"),
    ("artefacts", "artifacts"),
    ("grey", "gray"),
];

const BE_VERBS: &[&str] = &["is", "are", "was", "were", "be", "been", "being"];

const IRREGULAR_PARTICIPLES: &[&str] = &[
    "built", "chosen", "done", "drawn", "driven", "found", "given", "known", "made", "proven",
    "run", "seen", "sent", "set", "shown", "split", "taken", "written",
];

const MIXED_TERM_PAIRS: &[(&str, &str)] = &[
    ("copy number variation", "copy-number variation"),
    ("exome sequencing", "whole-exome sequencing"),
    ("e-mail", "email"),
    ("data set", "dataset"),
    ("work flow", "workflow"),
    ("open source", "open-source"),
];

/// Runs readability metrics, passive-voice detection, sentence-wall detection,
/// UK/US spelling lock, and terminology consistency checks on `input`.
#[must_use]
pub fn lint_text(input: &str, cfg: &LintConfig) -> LintReport {
    let cleaned = strip_markdown_noise(input);
    let sentences = split_sentences(&cleaned);
    let words: Vec<String> = extract_words(&cleaned);

    let word_count = words.len();
    let sentence_count = sentences.len().max(usize::from(word_count > 0));
    let syllable_count: usize = words.iter().map(|w| count_syllables(w)).sum();

    let avg_sentence_words = if sentence_count > 0 {
        word_count as f64 / sentence_count as f64
    } else {
        0.0
    };
    let avg_syllables = if word_count > 0 {
        syllable_count as f64 / word_count as f64
    } else {
        0.0
    };

    let flesch_reading_ease = if word_count > 0 {
        206.835 - 1.015 * avg_sentence_words - 84.6 * avg_syllables
    } else {
        0.0
    };
    let flesch_kincaid_grade = if word_count > 0 {
        (0.39 * avg_sentence_words + 11.8 * avg_syllables - 15.59).max(0.0)
    } else {
        0.0
    };

    let mut issues = Vec::new();
    let mut sentence_wall_count = 0usize;
    let mut passive_count = 0usize;
    let mut spelling_issue_count = 0usize;
    let mut terminology_issue_count = 0usize;

    for sent in &sentences {
        let s_words = extract_words(sent);
        if s_words.len() > cfg.max_sentence_words {
            sentence_wall_count += 1;
            issues.push(LintIssue {
                category: "sentence_wall".into(),
                message: format!(
                    "Sentence has {} words (exceeds {} word limit)",
                    s_words.len(),
                    cfg.max_sentence_words
                ),
                excerpt: truncate_excerpt(sent, 90),
            });
        }
        // Passive voice check: be-verb followed within 2 tokens by past participle
        for idx in 0..s_words.len() {
            if BE_VERBS.contains(&s_words[idx].as_str()) {
                for offset in 1..=2 {
                    if let Some(next_w) = s_words.get(idx + offset) {
                        if is_past_participle(next_w) {
                            passive_count += 1;
                            issues.push(LintIssue {
                                category: "passive_voice".into(),
                                message: format!(
                                    "Passive construction '{} {}'",
                                    s_words[idx], next_w
                                ),
                                excerpt: truncate_excerpt(sent, 90),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }

    // Spelling locale lock
    let mut seen_spelling = HashSet::new();
    for w in &words {
        for &(gb, us) in GB_US_PAIRS {
            let (disallowed, preferred) = match cfg.locale {
                SpellingLocale::EnGb => (us, gb),
                SpellingLocale::EnUs => (gb, us),
            };
            if w == disallowed && seen_spelling.insert(w.clone()) {
                spelling_issue_count += 1;
                issues.push(LintIssue {
                    category: "spelling".into(),
                    message: format!("Use '{preferred}' instead of '{disallowed}' for target locale"),
                    excerpt: disallowed.to_string(),
                });
            }
        }
    }

    // Terminology consistency (word-boundary aware)
    let lower_full = cleaned.to_lowercase();
    for &(a, b) in MIXED_TERM_PAIRS {
        if contains_whole_phrase(&lower_full, a) && contains_whole_phrase(&lower_full, b) {
            terminology_issue_count += 1;
            issues.push(LintIssue {
                category: "terminology".into(),
                message: format!("Inconsistent variant terms used together: '{a}' and '{b}'"),
                excerpt: format!("{a} / {b}"),
            });
        }
    }
    for (avoid, prefer) in &cfg.preferred_terms {
        let needle = avoid.trim().to_lowercase();
        if !needle.is_empty() && contains_whole_phrase(&lower_full, &needle) {
            terminology_issue_count += 1;
            issues.push(LintIssue {
                category: "terminology".into(),
                message: format!("Prefer '{prefer}' over '{avoid}'"),
                excerpt: avoid.clone(),
            });
        }
    }

    LintReport {
        word_count,
        sentence_count,
        syllable_count,
        avg_sentence_words,
        flesch_reading_ease,
        flesch_kincaid_grade,
        passive_count,
        sentence_wall_count,
        spelling_issue_count,
        terminology_issue_count,
        issues,
    }
}

fn contains_whole_phrase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        let step = haystack[idx..].chars().next().map_or(1, char::len_utf8);
        start = idx + step;
    }
    false
}

fn strip_markdown_links(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut pos = 0usize;
    while pos < line.len() {
        if let Some(open_b) = line[pos..].find('[') {
            let b_abs = pos + open_b;
            out.push_str(&line[pos..b_abs]);
            if let Some(close_b) = line[b_abs + 1..].find("](") {
                let label_start = b_abs + 1;
                let label_end = label_start + close_b;
                let url_start = label_end + 2;
                if let Some(close_p) = line[url_start..].find(')') {
                    out.push_str(&line[label_start..label_end]);
                    pos = url_start + close_p + 1;
                    continue;
                }
            }
            out.push('[');
            pos = b_abs + 1;
        } else {
            out.push_str(&line[pos..]);
            break;
        }
    }
    out
}

fn strip_markdown_noise(input: &str) -> String {
    let mut lines: Vec<&str> = input.lines().collect();
    // Strip leading YAML frontmatter when formatted as key: value lines
    if lines.first().map(|l| l.trim()) == Some("---") {
        if let Some(end_idx) = lines[1..].iter().position(|l| l.trim() == "---") {
            let fm_lines = &lines[1..1 + end_idx];
            let looks_yaml = !fm_lines.is_empty()
                && fm_lines.iter().all(|l| {
                    let t = l.trim();
                    t.is_empty()
                        || t.starts_with('#')
                        || l.starts_with(' ')
                        || l.starts_with('\t')
                        || t.contains(':')
                });
            if looks_yaml {
                lines = lines[end_idx + 2..].to_vec();
            }
        }
    }

    let mut out = String::new();
    let mut in_code = false;
    let mut in_math = false;
    for line in lines {
        let t = line.trim();
        if t.starts_with("```") || t.starts_with("~~~") {
            in_code = !in_code;
            continue;
        }
        if t == "$$" {
            in_math = !in_math;
            continue;
        }
        if in_code || in_math || t.starts_with("<!--") || t.starts_with('|') {
            continue;
        }
        let no_links = strip_markdown_links(t);
        let cleaned = no_links
            .trim_start_matches('#')
            .trim_start_matches('-')
            .trim_start_matches('*')
            .replace("**", "")
            .replace('`', "");
        if !cleaned.trim().is_empty() {
            out.push_str(cleaned.trim());
            out.push('\n');
        }
    }
    out
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        cur.push(ch);
        let is_term = matches!(ch, '.' | '!' | '?');
        let next_is_boundary = chars
            .get(i + 1)
            .map(|c| c.is_whitespace())
            .unwrap_or(true);
        if is_term && next_is_boundary {
            let trimmed = cur.trim();
            let last_tok = trimmed.split_whitespace().last().unwrap_or("");
            let is_numbered_list = last_tok
                .strip_suffix('.')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            let abbrev = is_numbered_list
                || matches!(
                    last_tok,
                    "e.g." | "i.e." | "al." | "Dr." | "Prof." | "Mr." | "Mrs." | "Ms." | "vs."
                        | "Eq." | "Tab." | "Fig." | "Ref." | "No."
                );
            if !abbrev && !trimmed.is_empty() {
                out.push(trimmed.to_string());
                cur.clear();
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn extract_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphabetic() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn count_syllables(word: &str) -> usize {
    let w = word.to_ascii_lowercase();
    if w.len() <= 3 {
        return 1;
    }
    let trimmed = w.strip_suffix('e').unwrap_or(&w);
    let mut count = 0usize;
    let mut prev_vowel = false;
    for b in trimmed.bytes() {
        let is_v = matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
        if is_v && !prev_vowel {
            count += 1;
        }
        prev_vowel = is_v;
    }
    count.max(1)
}

fn is_past_participle(word: &str) -> bool {
    if IRREGULAR_PARTICIPLES.contains(&word) {
        return true;
    }
    const ADJECTIVE_EXCLUSIONS: &[&str] = &[
        "speed",
        "need",
        "seed",
        "bed",
        "interested",
        "detailed",
        "based",
        "related",
        "associated",
        "involved",
        "expected",
        "limited",
        "complicated",
        "advanced",
        "tired",
        "worried",
        "pleased",
        "excited",
        "confused",
        "crowded",
    ];
    word.len() > 4 && word.ends_with("ed") && !ADJECTIVE_EXCLUSIONS.contains(&word)
}

fn truncate_excerpt(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_passive_spelling_wall_and_terminology() {
        let text = "The pipeline was executed on the dataset and data set to analyze pediatric color profiles while this extremely long and deliberately overextended sentence keeps rolling forward across forty plus consecutive words so that the sentence wall threshold fires cleanly on our readability audit engine without ever pausing for breath at all.";
        let report = lint_text(text, &LintConfig::default());
        assert!(report.word_count > 45);
        assert!(report.flesch_kincaid_grade > 5.0);
        assert!(report.passive_count >= 1);
        assert!(report.sentence_wall_count >= 1);
        assert!(report.spelling_issue_count >= 3);
        assert!(report.terminology_issue_count >= 1);

        // Word-boundary preferred term lock must not match substrings ("western" != "WES")
        let mut cfg = LintConfig::default();
        cfg.preferred_terms = vec![("WES".into(), "ES".into())];
        let clean_rep = lint_text(
            "Prof. Zané Lombard evaluated western cohorts that are based on ES data.",
            &cfg,
        );
        assert_eq!(clean_rep.terminology_issue_count, 0);
        assert_eq!(clean_rep.passive_count, 0);
        assert_eq!(clean_rep.sentence_count, 1);
    }
}
