//! Pure-Rust 15 Offline AI Skills & Hierarchical Map-Reduce Whole-Manuscript Analyzer.
//!
//! Runs strictly against loopback `127.0.0.1:11434` via `OllamaClient` (16 GB RAM-safe
//! open-weight tiers only: `smollm2:1.7b`, `phi4-mini`, `mistral:7b-instruct`), with a
//! deterministic zero-network local analytical fallback whenever Ollama is offline.

use crate::linter::{lint_text, LintConfig};
use crate::ollama::OllamaClient;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::vault::PrivacyPreflightScanner;
use std::collections::BTreeMap;

/// Descriptor for one of the 15 built-in offline AI writing & research skills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AiSkillSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub system_prompt: &'static str,
}

/// Complete 15 Offline AI Skills catalog matching Multi-Writer Wave H parity.
pub const OFFLINE_AI_SKILLS: [AiSkillSpec; 15] = [
    AiSkillSpec { id: "plain_english", name: "Plain-English Academic Rewrite", category: "Clarity", system_prompt: "Simplify dense academic prose without altering verified numbers or meaning." },
    AiSkillSpec { id: "de_ai_humanize", name: "De-AI / Anti-Slop Humanizer", category: "Clarity", system_prompt: "Remove stock AI transitions, inflated claims, and formulaic contrast constructions." },
    AiSkillSpec { id: "grammar_gb_us", name: "British/SA vs US Grammar Audit", category: "Style", system_prompt: "Audit spelling consistency, subject-verb agreement, and concise academic syntax." },
    AiSkillSpec { id: "latex_troubleshoot", name: "LaTeX Log & Macro Troubleshooter", category: "LaTeX", system_prompt: "Diagnose LaTeX compilation errors, unclosed braces, and package conflicts." },
    AiSkillSpec { id: "docx_layout_audit", name: "DOCX / Print Layout Troubleshooter", category: "Publishing", system_prompt: "Identify orphan headings, table overflow, and page-numbering mismatches." },
    AiSkillSpec { id: "citation_entailment", name: "Citation-to-Claim Auditor", category: "Integrity", system_prompt: "Verify that every quantitative claim is grounded in an explicit citation or ledger." },
    AiSkillSpec { id: "zero_fabrication_gate", name: "Zero-Fabrication Numeric Guard", category: "Integrity", system_prompt: "Flag unverified numbers, placeholder strings, or unsupported statistical claims." },
    AiSkillSpec { id: "reviewer2_critique", name: "Hostile Reviewer #2 Simulator", category: "Review", system_prompt: "Identify methodological weaknesses, missing controls, and overclaimed novelty." },
    AiSkillSpec { id: "viva_interrogator", name: "Viva Voce Oral Defence Coach", category: "Review", system_prompt: "Generate rigorous thesis examination questions and structured evidence-based answers." },
    AiSkillSpec { id: "abstract_distiller", name: "Structured Abstract Distiller", category: "Structure", system_prompt: "Condense manuscript findings into a tight Background/Methods/Results/Conclusion abstract." },
    AiSkillSpec { id: "cover_letter_builder", name: "Journal Cover Letter & Highlights", category: "Publishing", system_prompt: "Draft a concise journal submission cover letter grounded strictly in manuscript facts." },
    AiSkillSpec { id: "table_caption_split", name: "Short LOF/LOT Heading Splitter", category: "Structure", system_prompt: "Separate long captions into crisp 8-14 word LOF/LOT short headings plus full legends." },
    AiSkillSpec { id: "fiction_continuity", name: "Narrative & Character Continuity Check", category: "Fiction", system_prompt: "Check timeline chronology, character attributes, and POV consistency across scenes." },
    AiSkillSpec { id: "popia_phi_review", name: "POPIA / PHI De-Identification Review", category: "Privacy", system_prompt: "Flag indirect patient re-identification cues, institutional paths, and sample IDs." },
    AiSkillSpec { id: "executive_synthesis", name: "Whole-Manuscript Map-Reduce Synthesis", category: "Synthesis", system_prompt: "Synthesize chapter summaries into a coherent thesis-wide narrative and gap report." },
];

/// Looks up one of the 15 built-in skills by ID.
#[must_use]
pub fn get_skill(skill_id: &str) -> Option<&'static AiSkillSpec> {
    OFFLINE_AI_SKILLS.iter().find(|s| s.id == skill_id)
}

/// Output of running a skill or Map-Reduce manuscript analysis.
#[derive(Clone, Debug)]
pub struct SkillRunResult {
    pub skill_id: String,
    pub mode: String,
    pub chunk_count: usize,
    pub output: String,
}

impl SkillRunResult {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("skill_id".into(), JsonValue::String(self.skill_id.clone()));
        m.insert("mode".into(), JsonValue::String(self.mode.clone()));
        m.insert("chunk_count".into(), JsonValue::Number(self.chunk_count as f64));
        m.insert("output".into(), JsonValue::String(self.output.clone()));
        JsonValue::Object(m)
    }
}

/// Splits a long manuscript cleanly on heading/paragraph boundaries for 16 GB RAM-safe Map-Reduce.
///
/// Normalizes `\r\n` line endings and splits oversized single-block paragraphs cleanly on
/// UTF-8 character/word boundaries so no chunk exceeds `max_chars.max(256)` bytes.
#[must_use]
pub fn chunk_manuscript(text: &str, max_chars: usize) -> Vec<String> {
    let cap = max_chars.max(256);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut chunks = Vec::new();
    let mut cur = String::new();

    for para in normalized.split("\n\n") {
        let p = para.trim();
        if p.is_empty() {
            continue;
        }
        for piece in split_oversized_block(p, cap) {
            if !cur.is_empty() && cur.len() + piece.len() + 2 > cap {
                chunks.push(std::mem::take(&mut cur));
            }
            if !cur.is_empty() {
                cur.push_str("\n\n");
            }
            cur.push_str(piece);
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

fn split_oversized_block(block: &str, cap: usize) -> Vec<&str> {
    if block.len() <= cap {
        return vec![block];
    }
    let mut parts = Vec::new();
    let mut start = 0usize;
    while start < block.len() {
        let remaining = &block[start..];
        if remaining.len() <= cap {
            let tail = remaining.trim();
            if !tail.is_empty() {
                parts.push(tail);
            }
            break;
        }
        // Find largest valid UTF-8 boundary <= cap
        let mut cut = cap;
        while cut > 0 && !remaining.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            cut = remaining.chars().next().map_or(remaining.len(), char::len_utf8);
        }
        // Prefer breaking at newline, sentence boundary, or whitespace inside the second half
        let search_window = &remaining[..cut];
        let nice_cut = search_window
            .rfind('\n')
            .or_else(|| search_window.rfind(". "))
            .or_else(|| search_window.rfind(char::is_whitespace))
            .filter(|&pos| pos >= cut / 3)
            .map(|pos| pos + 1)
            .unwrap_or(cut);
        let safe_cut = if remaining.is_char_boundary(nice_cut) && nice_cut > 0 {
            nice_cut
        } else {
            cut
        };
        let slice = remaining[..safe_cut].trim();
        if !slice.is_empty() {
            parts.push(slice);
        }
        start += safe_cut;
    }
    parts
}

/// Executes a built-in AI skill over local loopback Ollama if available, falling back cleanly
/// to deterministic pure-Rust offline diagnostics when no local Ollama server is running.
pub fn run_offline_skill(
    skill_id: &str,
    text: &str,
    model: &str,
    client: Option<&OllamaClient>,
) -> Result<SkillRunResult> {
    let spec = get_skill(skill_id).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("unknown offline AI skill '{skill_id}'"))
    })?;
    let chunks = chunk_manuscript(text, 3_500);

    if let Some(ol) = client {
        if ol.is_available() {
            let mut partials = Vec::new();
            for (idx, ch) in chunks.iter().enumerate() {
                let prompt = format!("Chunk {}/{}:\n\n{}", idx + 1, chunks.len(), ch);
                let resp = ol.generate(model, &prompt, Some(spec.system_prompt))?;
                partials.push(resp);
            }
            // Hierarchical tree-reduction so large theses never overflow local context.
            let mut current = partials;
            let mut round = 0usize;
            while current.len() > 1 && round < 8 {
                round += 1;
                let joined = current.join("\n---\n");
                let groups = chunk_manuscript(&joined, 3_500);
                let mut next_round = Vec::with_capacity(groups.len());
                for grp in groups {
                    let reduce_prompt = format!(
                        "Synthesize these partial analyses into one concise, non-redundant report:\n\n{grp}"
                    );
                    next_round.push(ol.generate(model, &reduce_prompt, Some(spec.system_prompt))?);
                }
                current = next_round;
            }
            let combined = current.into_iter().next().unwrap_or_default();
            return Ok(SkillRunResult {
                skill_id: spec.id.to_string(),
                mode: format!("ollama_local:{model}"),
                chunk_count: chunks.len(),
                output: combined,
            });
        }
    }

    // Deterministic 100% offline local fallback (zero network, zero hallucinations)
    let report = lint_text(text, &LintConfig::default());
    let mut lines: Vec<String> = report
        .issues
        .iter()
        .take(8)
        .map(|f| format!("- [{}] {}", f.category, f.message))
        .collect();

    if skill_id == "popia_phi_review" {
        let scan = PrivacyPreflightScanner::default().scan_text(text, Some("manuscript"));
        lines.insert(
            0,
            format!(
                "- [popia_phi] Privacy preflight findings: {}",
                scan.findings.len()
            ),
        );
    } else if skill_id == "latex_troubleshoot" {
        let open_b = text.chars().filter(|&c| c == '{').count();
        let close_b = text.chars().filter(|&c| c == '}').count();
        if open_b != close_b {
            lines.insert(
                0,
                format!("- [latex] Unbalanced braces: {open_b} '{{' vs {close_b} '}}'"),
            );
        }
    } else if skill_id == "zero_fabrication_gate" {
        let upper = text.to_ascii_uppercase();
        for marker in ["TODO", "TBD", "PLACEHOLDER", "XXX", "NAN"] {
            if upper.contains(marker) {
                lines.insert(
                    0,
                    format!("- [zero_fabrication] Detected unresolved marker '{marker}'"),
                );
            }
        }
    }

    let summary = format!(
        "[Offline Deterministic Analysis — {} ({} chunk(s))]\nWords: {} | Sentences: {} | FK Grade: {:.1} | Lint findings: {}\n{}",
        spec.name,
        chunks.len(),
        report.word_count,
        report.sentence_count,
        report.flesch_kincaid_grade,
        report.issues.len(),
        lines.join("\n")
    );
    Ok(SkillRunResult {
        skill_id: spec.id.to_string(),
        mode: "offline_deterministic_fallback".into(),
        chunk_count: chunks.len(),
        output: summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifteen_skills_and_mapreduce_chunking_work_offline() {
        assert_eq!(OFFLINE_AI_SKILLS.len(), 15);
        assert!(get_skill("reviewer2_critique").is_some());
        let long_doc = (0..12)
            .map(|i| format!("# Chapter {i}\n\nThis paragraph evaluates CNV recall in cohort {i}."))
            .collect::<Vec<_>>()
            .join("\n\n");
        let chunks = chunk_manuscript(&long_doc, 300);
        assert!(chunks.len() >= 3);

        let res = run_offline_skill("plain_english", &long_doc, "smollm2:1.7b", None).unwrap();
        assert_eq!(res.mode, "offline_deterministic_fallback");
        assert!(res.chunk_count >= 1);
        assert!(res.output.contains("Plain-English Academic Rewrite"));

        // Windows CRLF and single-block oversized text chunking
        let crlf_doc = "Para 1.\r\n\r\nPara 2.\r\n\r\n".repeat(40);
        let crlf_chunks = chunk_manuscript(&crlf_doc, 300);
        assert!(crlf_chunks.len() >= 2);
        let single_wall = "word ".repeat(300);
        let wall_chunks = chunk_manuscript(&single_wall, 300);
        assert!(wall_chunks.len() >= 4);
        assert!(wall_chunks.iter().all(|c| c.len() <= 300));
    }
}
