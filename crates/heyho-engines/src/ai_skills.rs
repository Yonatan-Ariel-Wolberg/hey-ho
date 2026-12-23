//! Pure-Rust 15 Offline AI Skills & Hierarchical Map-Reduce Whole-Manuscript Analyzer.
//!
//! Runs strictly against loopback `127.0.0.1:11434` via `OllamaClient` (16 GB RAM-safe
//! open-weight tiers only: `smollm2:1.7b`, `phi4-mini`, `mistral:7b-instruct`), with a
//! deterministic zero-network local analytical fallback whenever Ollama is offline.

use crate::linter::{lint_text, LintConfig};
use crate::ollama::OllamaClient;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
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
#[must_use]
pub fn chunk_manuscript(text: &str, max_chars: usize) -> Vec<String> {
    let cap = max_chars.max(256);
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for para in text.split("\n\n") {
        let p = para.trim();
        if p.is_empty() {
            continue;
        }
        if !cur.is_empty() && cur.len() + p.len() + 2 > cap {
            chunks.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push_str("\n\n");
        }
        cur.push_str(p);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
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
                let prompt = format!(
                    "Chunk {}/{}:\n\n{}",
                    idx + 1,
                    chunks.len(),
                    ch
                );
                let resp = ol.generate(model, &prompt, Some(spec.system_prompt))?;
                partials.push(resp);
            }
            let combined = if partials.len() == 1 {
                partials.remove(0)
            } else {
                let reduce_prompt = format!(
                    "Synthesize these {} chunk analyses into one concise, non-redundant report:\n\n{}",
                    partials.len(),
                    partials.join("\n---\n")
                );
                ol.generate(model, &reduce_prompt, Some(spec.system_prompt))?
            };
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
    let summary = format!(
        "[Offline Deterministic Analysis — {} ({} chunk(s))]\nWords: {} | Sentences: {} | FK Grade: {:.1} | Lint findings: {}\n{}",
        spec.name,
        chunks.len(),
        report.word_count,
        report.sentence_count,
        report.flesch_kincaid_grade,
        report.issues.len(),
        report
            .issues
            .iter()
            .take(8)
            .map(|f| format!("- [{}] {}", f.category, f.message))
            .collect::<Vec<_>>()
            .join("\n")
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
    }
}
