//! Pure-Rust Okapi BM25 full-text project search indexer.

use crate::binder::{BinderProject, BinderSection};
use crate::error::Result;
use std::collections::{HashMap, HashSet};

/// Ranked search result hit returned by [`Bm25Index::search`].
#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub doc_id: String,
    pub title: String,
    pub score: f64,
    pub snippet: String,
    pub matched_terms: Vec<String>,
}

struct IndexedDoc {
    id: String,
    title: String,
    raw_text: String,
    len: usize,
    term_freqs: HashMap<String, usize>,
}

/// Okapi BM25 inverted index (`k1 = 1.5`, `b = 0.75` by default).
#[derive(Default)]
pub struct Bm25Index {
    docs: Vec<IndexedDoc>,
    doc_freqs: HashMap<String, usize>,
    total_tokens: usize,
    k1: f64,
    b: f64,
}

impl Bm25Index {
    /// Creates an empty Okapi BM25 index with standard hyperparameters (`k1=1.5`, `b=0.75`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            docs: Vec::new(),
            doc_freqs: HashMap::new(),
            total_tokens: 0,
            k1: 1.5,
            b: 0.75,
        }
    }

    /// Indexes a single document (combining title with 2x boost + body text).
    pub fn add_document(&mut self, id: &str, title: &str, text: &str) {
        let mut term_freqs: HashMap<String, usize> = HashMap::new();
        let mut token_count = 0usize;

        for tok in tokenize(title) {
            *term_freqs.entry(tok).or_insert(0) += 2;
            token_count += 2;
        }
        for tok in tokenize(text) {
            *term_freqs.entry(tok).or_insert(0) += 1;
            token_count += 1;
        }

        for term in term_freqs.keys() {
            *self.doc_freqs.entry(term.clone()).or_insert(0) += 1;
        }

        self.total_tokens += token_count;
        self.docs.push(IndexedDoc {
            id: id.to_string(),
            title: title.to_string(),
            raw_text: text.to_string(),
            len: token_count.max(1),
            term_freqs,
        });
    }

    /// Indexes all non-trash items in a [`BinderProject`].
    pub fn index_binder(&mut self, project: &BinderProject) -> Result<usize> {
        let mut count = 0usize;
        for item in &project.items {
            if item.section == BinderSection::Trash {
                continue;
            }
            if let Ok(content) = project.read_item(&item.id) {
                self.add_document(&item.id, &item.title, &content);
                count += 1;
            }
        }
        Ok(count)
    }

    /// Searches the index with Okapi BM25 ranking and returns up to `limit` hits.
    #[must_use]
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        if self.docs.is_empty() || limit == 0 {
            return Vec::new();
        }
        let q_terms: Vec<String> = {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for t in tokenize(query) {
                if seen.insert(t.clone()) {
                    out.push(t);
                }
            }
            out
        };
        if q_terms.is_empty() {
            return Vec::new();
        }

        let n = self.docs.len() as f64;
        let avgdl = (self.total_tokens as f64 / n).max(1.0);
        let mut hits = Vec::new();

        for doc in &self.docs {
            let mut score = 0.0f64;
            let mut matched = Vec::new();
            for term in &q_terms {
                let tf = *doc.term_freqs.get(term).unwrap_or(&0) as f64;
                if tf <= 0.0 {
                    continue;
                }
                let df = *self.doc_freqs.get(term).unwrap_or(&0) as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0).ln();
                let denom = tf + self.k1 * (1.0 - self.b + self.b * (doc.len as f64 / avgdl));
                score += idf * (tf * (self.k1 + 1.0)) / denom;
                matched.push(term.clone());
            }
            if score > 0.0 {
                let snippet = build_snippet(&doc.raw_text, &matched);
                hits.push(SearchHit {
                    doc_id: doc.id.clone(),
                    title: doc.title.clone(),
                    score,
                    snippet,
                    matched_terms: matched,
                });
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(limit);
        hits
    }
}

/// Case-folded alphanumeric tokenizer for BM25 indexing and querying.
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn build_snippet(text: &str, terms: &[String]) -> String {
    let lower = text.to_lowercase();
    let best_pos = terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);

    let start = text
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|&i| i <= best_pos.saturating_sub(40))
        .last()
        .unwrap_or(0);
    let end = text
        .char_indices()
        .map(|(i, _)| i)
        .find(|&i| i >= (best_pos + 120).min(text.len()))
        .unwrap_or(text.len());

    text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bm25_ranks_relevant_documents_first() {
        let mut idx = Bm25Index::new();
        idx.add_document(
            "d1",
            "Introduction",
            "Exome sequencing detects copy number variation across pediatric cohorts.",
        );
        idx.add_document(
            "d2",
            "Consensus Merging",
            "Consensus CNV merging improves precision and recall using reciprocal overlap and breakpoint refinement.",
        );
        idx.add_document("d3", "Recipes", "Bake sourdough bread at high temperature.");

        let hits = idx.search("consensus breakpoint precision", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_id, "d2");
        assert!(hits[0].score > 0.0);
        assert!(hits[0].snippet.contains("Consensus"));
    }
}
