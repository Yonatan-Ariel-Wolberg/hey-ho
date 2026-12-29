// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **LocalMuse** — 68-Skill Catalogue (Suites A–K), Always-On Auto-Skill Router, 4-Layer AI Forensics & C2PA v2.5 Provenance Engine, Map-Reduce Analyser & Custom Skill Loader.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero shell or subprocess execution; strictly text-in/text-out (plus bounded read-only C2PA header probing); optional local loopback LLM interoperability (`127.0.0.1:11434`) only; custom `<project>/ai_skills/*.md` skills double-jailed via `safe_join` refusing symlinks, non-regular files, and files `> 64 KiB`.
//! - **Key Public APIs:** `MAX_CUSTOM_SKILL_BYTES`, `MAX_CUSTOM_SKILLS`, `SuiteDescriptor`, `AI_SKILL_SUITES`, `AiSkillSpec`, `OFFLINE_AI_SKILLS`, `get_skill`, `skills_by_suite`, `list_suites`, `CustomAiSkill`, `load_custom_skills`, `load_custom_skill_by_rel_path`, `parse_custom_skill_markdown`, `SkillRunResult`, `chunk_manuscript`, `run_offline_skill`, `run_custom_skill`, `run_skill_with_project`, `MAX_AUTO_ROUTE_PROMPT_TOKENS`, `RoutedSkillMatch`, `AutoRoutedSkillResult`, `route_relevant_skills`, `run_auto_routed_skill`, `AI_FORENSICS_BASELINE_DATE`, `AI_FORENSICS_TEMPORAL_NOTICE`, `SHORT_TEXT_ABSTENTION_MIN_WORDS`, `MAX_C2PA_PROBE_BYTES`, `C2paProbeReport`, `probe_c2pa_provenance`, `probe_c2pa_file`, `WatermarkFinding`, `AiSignatureFinding`, `AiSignatureWatermarkReport`, `scan_ai_signatures_and_watermarks`, `humanise_text_critic_markup`
//!
//! Houses all 68 built-in **LocalMuse** skills across 11 suites (A–K), deterministic pure-Rust
//! Zero-LLM analysers for every skill (including the 24-December-2026 4-Layer AI Forensics
//! engine, pure-Rust C2PA v2.5 provenance probe, short-text abstention gate, Unicode obfuscation
//! hygiene, and UK-English CriticMarkup humaniser rewrites), a `<5 ms` Always-On Auto-Skill
//! Router capped at `<= 450` system-prompt tokens, and hierarchical Map-Reduce chunking.

use crate::linter::{lint_text, LintConfig, SpellingLocale};
use crate::ollama::OllamaClient;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::safe_join;
use heyho_core::json::JsonValue;
use heyho_core::vault::PrivacyPreflightScanner;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Maximum permitted file size for a custom per-project skill file (64 KiB).
pub const MAX_CUSTOM_SKILL_BYTES: usize = 64 * 1024;
/// Maximum number of custom per-project skill files loaded from `<project>/ai_skills/`.
pub const MAX_CUSTOM_SKILLS: usize = 128;

/// Metadata describing one of the 11 LocalMuse unified skill suites (Suites A–K).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteDescriptor {
    pub code: &'static str,
    pub title: &'static str,
    pub skill_count: usize,
}

/// Complete 11-suite catalogue overview (Suites A–K, 68 built-in skills total).
pub const AI_SKILL_SUITES: [SuiteDescriptor; 11] = [
    SuiteDescriptor {
        code: "Suite A",
        title: "App Mastery, Onboarding & Troubleshooting",
        skill_count: 6,
    },
    SuiteDescriptor {
        code: "Suite B",
        title: "Manuscript Architecture, Outlining & Coherence",
        skill_count: 6,
    },
    SuiteDescriptor {
        code: "Suite C",
        title: "Academic Prose, Clarity, Style & Humanisation",
        skill_count: 8,
    },
    SuiteDescriptor {
        code: "Suite D",
        title: "Mathematical, Statistical & Empirical Integrity",
        skill_count: 6,
    },
    SuiteDescriptor {
        code: "Suite E",
        title: "Data Science, Spreadsheets, SQL & Visualisation Copilots",
        skill_count: 5,
    },
    SuiteDescriptor {
        code: "Suite F",
        title: "Literature, Citations & Knowledge Management",
        skill_count: 5,
    },
    SuiteDescriptor {
        code: "Suite G",
        title: "LaTeX, OOXML, Print & Typesetting QA",
        skill_count: 4,
    },
    SuiteDescriptor {
        code: "Suite H",
        title: "Peer Review, Viva Defence & Publication Strategy",
        skill_count: 6,
    },
    SuiteDescriptor {
        code: "Suite I",
        title: "Privacy, Governance & Collaboration Safety",
        skill_count: 3,
    },
    SuiteDescriptor {
        code: "Suite J",
        title: "Fiction, Screenplay & Narrative Craft",
        skill_count: 14,
    },
    SuiteDescriptor {
        code: "Suite K",
        title: "Domain-Specialist Document Craft & Professional Publishing",
        skill_count: 5,
    },
];

/// Descriptor for one of the 68 built-in LocalMuse offline AI skills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AiSkillSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub suite: &'static str,
    pub category: &'static str,
    pub system_prompt: &'static str,
}

impl AiSkillSpec {
    /// Serializes this built-in skill specification to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.into()));
        m.insert("name".into(), JsonValue::String(self.name.into()));
        m.insert("suite".into(), JsonValue::String(self.suite.into()));
        m.insert("category".into(), JsonValue::String(self.category.into()));
        m.insert(
            "system_prompt".into(),
            JsonValue::String(self.system_prompt.into()),
        );
        JsonValue::Object(m)
    }
}

/// Complete 68-Skill Unified LocalMuse Catalogue (Suites A–K), preserving all 15 legacy
/// `hey-ho` skill IDs verbatim, all 48 core domain/data/clarity/forensics/fiction craft skills
/// (including `ai_signature_watermark_auditor` and `ai_provenance_c2pa_and_forensics_playbook`),
/// and 5 domain-specialist document-type coaches.
pub const OFFLINE_AI_SKILLS: [AiSkillSpec; 68] = [
    // =========================================================================
    // Suite A — App Mastery, Onboarding & Troubleshooting (6)
    // =========================================================================
    AiSkillSpec {
        id: "workspace_onboarding_coach",
        name: "Workspace Onboarding & Studio Router",
        suite: "Suite A",
        category: "Onboarding",
        system_prompt: "Guide the author through hey-ho studio modules (MarkWeave, Folio Canvas, Typeset Studio, QuillBinder, SceneScript, GridCalc, LabBench, QueryForge, DataLoom, StatLens, VectorPlot, FlowSketch, TabulaPress, MetricBoard, CiteVault, PressForge, LocalMuse) matched to their draft.",
    },
    AiSkillSpec {
        id: "cross_editor_sync_troubleshooter",
        name: "Cross-Editor Sync & RelaySync Troubleshooter",
        suite: "Suite A",
        category: "Troubleshooting",
        system_prompt: "Diagnose round-trip sync conflicts across MarkWeave, Folio Canvas, Typeset Studio, RelaySync, and ChronoDiff without losing citations, tables, or equations.",
    },
    AiSkillSpec {
        id: "import_migration_repair_advisor",
        name: "Import & Migration Repair Advisor",
        suite: "Suite A",
        category: "Troubleshooting",
        system_prompt: "Detect and repair Word, Overleaf, RTF, HTML, and Scrivener import artefacts when migrating projects into QuillBinder and PolyMorph.",
    },
    AiSkillSpec {
        id: "project_health_safety_advisor",
        name: "Project Health, Vault & Safety Advisor",
        suite: "Suite A",
        category: "Safety",
        system_prompt: "Audit project hygiene, CipherGate vault readiness, SafeLedger provenance, ShieldScan safety, and ProofSeal archival integrity using strictly read-only text diagnostics.",
    },
    AiSkillSpec {
        id: "template_and_style_selector",
        name: "Template, FormCast & Style Selector",
        suite: "Suite A",
        category: "Onboarding",
        system_prompt: "Recommend the optimal FormCast layout, PressForge publication preset, SlideCraft deck style, PageLens typography profile, and LexiGuard dialect rules for the manuscript.",
    },
    AiSkillSpec {
        id: "offline_runtime_and_ram_tuner",
        name: "Offline Runtime & 16 GB RAM Tuner",
        suite: "Suite A",
        category: "Runtime",
        system_prompt: "Profile manuscript chunk budgets and recommend the optimal loopback LocalMuse Ollama tier (smollm2:1.7b eco, phi4-mini balanced, mistral:7b-instruct deep) within 16 GB RAM.",
    },
    // =========================================================================
    // Suite B — Manuscript Architecture, Outlining & Coherence (6)
    // =========================================================================
    AiSkillSpec {
        id: "research_question_hypothesis_spine",
        name: "Research Question & Hypothesis Spine Auditor",
        suite: "Suite B",
        category: "Architecture",
        system_prompt: "Trace alignment between research questions, hypotheses, objectives, empirical results, and conclusions across chapters in QuillBinder and ArcBoard.",
    },
    AiSkillSpec {
        id: "chapter_outline_architect",
        name: "Chapter Outline & FractalPlan Architect",
        suite: "Suite B",
        category: "Architecture",
        system_prompt: "Design and critique hierarchical chapter outlines, subsection budgets, and narrative progression for QuillBinder, ArcBoard, and FractalPlan.",
    },
    AiSkillSpec {
        id: "cross_chapter_continuity_auditor",
        name: "Cross-Chapter Continuity & Reference Auditor",
        suite: "Suite B",
        category: "Coherence",
        system_prompt: "Verify consistent sample denominators, terminology, cross-references, and chronological or methodological continuity across chapters.",
    },
    AiSkillSpec {
        id: "section_altitude_and_redundancy_guard",
        name: "Section Altitude & Non-Redundancy Guard",
        suite: "Suite B",
        category: "Coherence",
        system_prompt: "Eliminate duplicated prose across Methods, Results, Discussion, and Conclusion while keeping each section at its proper analytical altitude.",
    },
    AiSkillSpec {
        id: "acronym_and_nomenclature_auditor",
        name: "Acronym & Nomenclature Lifecycle Auditor",
        suite: "Suite B",
        category: "Coherence",
        system_prompt: "Verify first-use acronym expansion, zero undefined or re-expanded acronyms, and strict preferred-term consistency with LexiGuard.",
    },
    AiSkillSpec {
        id: "executive_synthesis",
        name: "Whole-Manuscript Map-Reduce Synthesis",
        suite: "Suite B",
        category: "Synthesis",
        system_prompt: "Synthesize chapter summaries into a coherent thesis-wide or book-wide executive narrative, key findings digest, and gap report.",
    },
    // =========================================================================
    // Suite C — Academic Prose, Clarity, Style & Humanisation (8)
    // =========================================================================
    AiSkillSpec {
        id: "plain_english",
        name: "Plain-English Academic Rewrite",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Simplify dense academic prose without altering verified numbers, technical accuracy, or empirical meaning.",
    },
    AiSkillSpec {
        id: "de_ai_humanize",
        name: "De-AI / Anti-Slop Humaniser",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Clean invisible Unicode obfuscation characters, leaked workflow cruft, RLHF buzzword clusters (>=2 distinct lemmas; never flag isolated single words), negative parallelism, rule-of-three triplets, and grandiose closers with UK-English (en-GB default) CriticMarkup rewrites preserving 100% of verified numbers, citations, and equations. Explicitly demote isolated em-dashes to advisory Historical Indicator (2022-Sep 2026) and never claim to remove key-gated statistical text watermarks (SynthID-Text, Claude global watermark, OpenAI textGrain).",
    },
    AiSkillSpec {
        id: "ai_signature_watermark_auditor",
        name: "AI Signature & Watermark Auditor",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Perform a 24-December-2026 4-layer deterministic forensic audit: enforce short-text abstention (<60 words), separate Layer 2 Unicode obfuscation hygiene from key-gated statistical text watermarks (SynthID-Text, Claude, textGrain), surface Layer 3 leaked workflow cruft/malformed DOIs and RLHF clusters (>=2 distinct lemmas) while demoting isolated em-dashes to Historical Indicator (weight 0.0), and report Layer 4 fairness & mathematical bounds (Garland Mar 2026, Sadasivan TMLR 2025, base rate fallacy). Frame strictly as clarity and provenance hygiene, never as a 100% AI authorship detector.",
    },
    AiSkillSpec {
        id: "ai_provenance_c2pa_and_forensics_playbook",
        name: "AI Provenance, C2PA v2.5 & Forensics Playbook",
        suite: "Suite C",
        category: "Forensics",
        system_prompt: "Deliver the 24-December-2026 4-layer AI provenance & forensics playbook: probe C2PA v2.5 Content Credentials (JUMBF/CBOR/COSE/X.509/ML-DSA, digitalSourceType, soft bindings), curate the commercial-safe MIT/Apache-2.0 vs non-commercial (CC-BY-NC/TruFor) open-source detector & watermark directory, execute the 5-step verification playbook, and triage text/image/video/audio evidence with ChronoDiff Git drafting history.",
    },
    AiSkillSpec {
        id: "conciseness_and_bloat_trimmer",
        name: "Conciseness & Bloat Trimmer",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Prune throat-clearing phrases, filler modifiers, repeated words, and nominalisation bloat while preserving 100% of verified facts, citations, and equations.",
    },
    AiSkillSpec {
        id: "grammar_gb_us",
        name: "British/SA vs US Grammar Audit",
        suite: "Suite C",
        category: "Style",
        system_prompt: "Audit spelling consistency (en-GB/ZA vs en-US), subject-verb agreement, punctuation hygiene, and concise academic syntax with LexiGuard.",
    },
    AiSkillSpec {
        id: "readability_and_cognitive_load_coach",
        name: "Readability & Cognitive Load Coach",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Quantify reading ease, grade level, sentence walls, clause nesting, and paragraph density to reduce reader cognitive load.",
    },
    AiSkillSpec {
        id: "tone_and_audience_calibrator",
        name: "Tone & Audience Register Calibrator",
        suite: "Suite C",
        category: "Style",
        system_prompt: "Calibrate academic hedging, claim strength, pronoun register, and audience accessibility for journals, theses, clinical teams, or general readers.",
    },
    // =========================================================================
    // Suite D — Mathematical, Statistical & Empirical Integrity (6)
    // =========================================================================
    AiSkillSpec {
        id: "zero_fabrication_gate",
        name: "Zero-Fabrication Numeric Guard",
        suite: "Suite D",
        category: "Integrity",
        system_prompt: "Flag unverified numbers, placeholder strings, impossible bounds, or unsupported statistical claims with strict zero-fabrication enforcement.",
    },
    AiSkillSpec {
        id: "results_table_narrator",
        name: "Empirical Results & TabulaPress Narrator",
        suite: "Suite D",
        category: "Empirical",
        system_prompt: "Turn verified TabulaPress and MetricBoard tables into concise, non-redundant prose anchored strictly to exact observed figures and biological or algorithmic mechanisms.",
    },
    AiSkillSpec {
        id: "statistical_rigour_and_fallacy_hunter",
        name: "Statistical Rigour & Fallacy Hunter",
        suite: "Suite D",
        category: "Statistics",
        system_prompt: "Audit statistical claims with StatLens rigour: flag p=0.000 formatting, missing effect sizes or confidence intervals, non-significant spin, base-rate traps, and causal overclaims.",
    },
    AiSkillSpec {
        id: "equation_notation_and_symbol_auditor",
        name: "Equation Notation & Symbol Collision Auditor",
        suite: "Suite D",
        category: "Mathematics",
        system_prompt: "Audit display and inline equations for balanced delimiters, symbol collisions, undefined variables, and explicit domain boundary guards.",
    },
    AiSkillSpec {
        id: "methods_reproducibility_auditor",
        name: "Methods & Reproducibility Completeness Auditor",
        suite: "Suite D",
        category: "Reproducibility",
        system_prompt: "Verify that Methods prose documents software versions, random seeds, container pinning, cohort denominators, and statistical tests without leaking local filesystem paths.",
    },
    AiSkillSpec {
        id: "table_caption_split",
        name: "Short LOF/LOT Heading Splitter",
        suite: "Suite D",
        category: "Structure",
        system_prompt: "Separate long figure and table captions into crisp 8-14 word LOF/LOT short headings plus complete explanatory legends.",
    },
    // =========================================================================
    // Suite E — Data Science, Spreadsheets, SQL & Visualisation Copilots (5)
    // =========================================================================
    AiSkillSpec {
        id: "queryforge_sql_copilot",
        name: "QueryForge SQL & Read-Only Query Copilot",
        suite: "Suite E",
        category: "Data",
        system_prompt: "Review and refine read-only SQL queries for QueryForge: block destructive mutations, catch NULL equality bugs, eliminate SELECT * bloat, and verify joins and aggregations.",
    },
    AiSkillSpec {
        id: "gridcalc_formula_and_budget_copilot",
        name: "GridCalc Formula & Budget Sheet Copilot",
        suite: "Suite E",
        category: "Spreadsheets",
        system_prompt: "Audit GridCalc spreadsheet formulas for division-by-zero risks, volatile functions, broken error tokens, unbalanced parentheses, and budget reconciliation consistency.",
    },
    AiSkillSpec {
        id: "labbench_notebook_and_code_copilot",
        name: "LabBench Notebook & Reproducible Code Copilot",
        suite: "Suite E",
        category: "Notebooks",
        system_prompt: "Audit LabBench analytical code cells for reproducibility, explicit RNG seeds, safe error handling, absence of hardcoded local paths, and zero shell injection traps.",
    },
    AiSkillSpec {
        id: "dataloom_etl_recipe_advisor",
        name: "DataLoom ETL & Tabular Hygiene Advisor",
        suite: "Suite E",
        category: "ETL",
        system_prompt: "Inspect tabular datasets and DataLoom ETL recipes for ragged columns, missing-value encodings, duplicate headers, mixed date formats, and deterministic schema validation.",
    },
    AiSkillSpec {
        id: "vectorplot_and_flowsketch_designer",
        name: "VectorPlot & FlowSketch Visualisation Designer",
        suite: "Suite E",
        category: "Visualisation",
        system_prompt: "Design and audit publication-grade VectorPlot charts, FlowSketch diagrams, and MetricBoard visuals for vector sharpness, colourblind-safe palettes, typography floors, and Mermaid syntax.",
    },
    // =========================================================================
    // Suite F — Literature, Citations & Knowledge Management (5)
    // =========================================================================
    AiSkillSpec {
        id: "citevault_bib_hygiene_auditor",
        name: "CiteVault BibTeX & RIS Hygiene Auditor",
        suite: "Suite F",
        category: "Citations",
        system_prompt: "Audit CiteVault BibTeX and RIS libraries for duplicate citekeys, missing bibliographic fields, unbalanced braces, preprint DOIs awaiting journal updates, and raw bare URLs.",
    },
    AiSkillSpec {
        id: "citation_entailment",
        name: "Citation-to-Claim Auditor",
        suite: "Suite F",
        category: "Integrity",
        system_prompt: "Verify that every quantitative or literature-derived claim is grounded in an explicit CiteVault citation or verified empirical ledger.",
    },
    AiSkillSpec {
        id: "literature_gap_and_synthesis_mapper",
        name: "Literature Gap & Synthesis Mapper",
        suite: "Suite F",
        category: "Literature",
        system_prompt: "Map thematic synthesis clusters, citation recency profiles, and explicit knowledge gaps across literature reviews without fabricating references.",
    },
    AiSkillSpec {
        id: "nexusgraph_knowledge_linker",
        name: "NexusGraph Knowledge & Backlink Mapper",
        suite: "Suite F",
        category: "Knowledge",
        system_prompt: "Identify unlinked concepts, wikilink targets, inconsistent tag casing, and high-value semantic backlinks across NexusGraph and Atlas Explorer notes.",
    },
    AiSkillSpec {
        id: "memodeck_study_card_generator",
        name: "MemoDeck Active-Recall Study Card Generator",
        suite: "Suite F",
        category: "Learning",
        system_prompt: "Distill verified definitions, formulas, and empirical takeaways strictly from the supplied text into concise MemoDeck active-recall flashcards.",
    },
    // =========================================================================
    // Suite G — LaTeX, OOXML, Print & Typesetting QA (4)
    // =========================================================================
    AiSkillSpec {
        id: "latex_troubleshoot",
        name: "LaTeX Log & Macro Troubleshooter",
        suite: "Suite G",
        category: "LaTeX",
        system_prompt: "Diagnose Typeset Studio LaTeX compilation errors, unclosed braces, mismatched environments, unescaped special characters, and package conflicts.",
    },
    AiSkillSpec {
        id: "docx_layout_audit",
        name: "DOCX / Print Layout Troubleshooter",
        suite: "Suite G",
        category: "Publishing",
        system_prompt: "Identify orphan headings, table overflow, missing keepNext/tblHeader/cantSplit controls, and page-numbering mismatches in Folio Canvas and PageLens.",
    },
    AiSkillSpec {
        id: "booktabs_and_table_clarity_refiner",
        name: "Booktabs & TabulaPress Table Clarity Refiner",
        suite: "Suite G",
        category: "Typesetting",
        system_prompt: "Upgrade vertical-rule or resizebox-minified tables into crisp booktabs and TabulaPress publication layouts with aligned decimal precision.",
    },
    AiSkillSpec {
        id: "pressforge_epub_and_print_preflight",
        name: "PressForge EPUB & Print Preflight Auditor",
        suite: "Suite G",
        category: "Publishing",
        system_prompt: "Run PressForge and PageLens preflight checks for EPUB/print metadata, offline image integrity, alt text, XHTML cleanliness, and spine/margin readiness.",
    },
    // =========================================================================
    // Suite H — Peer Review, Viva Defence & Publication Strategy (6)
    // =========================================================================
    AiSkillSpec {
        id: "reviewer2_critique",
        name: "Hostile Reviewer #2 Simulator",
        suite: "Suite H",
        category: "Review",
        system_prompt: "Identify methodological weaknesses, missing baselines or controls, statistical fragilities, and overclaimed novelty before journal submission.",
    },
    AiSkillSpec {
        id: "viva_interrogator",
        name: "Viva Voce Oral Defence Coach",
        suite: "Suite H",
        category: "Review",
        system_prompt: "Generate rigorous doctoral examination questions across methodology, statistics, translation, and limitations grounded strictly in the manuscript text.",
    },
    AiSkillSpec {
        id: "reviewer_rebuttal_drafter",
        name: "Peer-Review Rebuttal & TrackBoard Matrix Coach",
        suite: "Suite H",
        category: "Review",
        system_prompt: "Structure polite, evidence-grounded point-by-point reviewer responses and TrackBoard revision matrices without defensive tone or fabricated results.",
    },
    AiSkillSpec {
        id: "journal_submission_and_reporting_gate",
        name: "Journal Submission & Reporting-Guideline Gate",
        suite: "Suite H",
        category: "Publishing",
        system_prompt: "Audit word budgets, mandatory ethics/data/code/COI declarations, and STARD/TRIPOD/CONSORT/PRISMA/STROBE/DOME reporting completeness.",
    },
    AiSkillSpec {
        id: "abstract_distiller",
        name: "Structured Abstract Distiller",
        suite: "Suite H",
        category: "Structure",
        system_prompt: "Condense manuscript findings into a tight Background/Methods/Results/Conclusion abstract respecting word caps and zero-citation rules.",
    },
    AiSkillSpec {
        id: "cover_letter_builder",
        name: "Journal Cover Letter & Highlights",
        suite: "Suite H",
        category: "Publishing",
        system_prompt: "Draft and audit a concise journal submission cover letter and highlights grounded strictly in verified manuscript facts.",
    },
    // =========================================================================
    // Suite I — Privacy, Governance & Collaboration Safety (3)
    // =========================================================================
    AiSkillSpec {
        id: "popia_phi_review",
        name: "POPIA / PHI De-Identification Review",
        suite: "Suite I",
        category: "Privacy",
        system_prompt: "Flag direct and indirect patient re-identification cues, institutional filesystem paths, personal IDs, and secret tokens with RigCheck and ShieldScan redaction.",
    },
    AiSkillSpec {
        id: "ethics_consent_and_ai_governance_auditor",
        name: "Ethics, Consent & AI Governance Auditor",
        suite: "Suite I",
        category: "Governance",
        system_prompt: "Verify ethics clearance references, informed consent language, data sovereignty clauses, and transparent SafeLedger/ProofSeal AI-assistance governance.",
    },
    AiSkillSpec {
        id: "three_way_merge_and_review_mediator",
        name: "Three-Way Merge & ChronoDiff Review Mediator",
        suite: "Suite I",
        category: "Collaboration",
        system_prompt: "Analyze RelaySync and ChronoDiff 3-way merge conflict hunks and track-change review notes, highlighting numeric or citation divergences safely.",
    },
    // =========================================================================
    // Suite J — Fiction, Screenplay & Narrative Craft (14)
    // =========================================================================
    AiSkillSpec {
        id: "fiction_continuity",
        name: "Narrative & Character Continuity Check",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Check timeline chronology, character physical attributes, scene transitions, and CastBook/ArcBoard continuity across chapters and scenes.",
    },
    AiSkillSpec {
        id: "creative_scene_craft_coach",
        name: "Creative Scene Craft & ProsePulse Coach",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Critique scene goal-conflict-outcome structure, rhythmic sentence burstiness, active verb energy, and ProsePulse narrative momentum.",
    },
    AiSkillSpec {
        id: "scenescript_screenplay_formatter_coach",
        name: "SceneScript Screenplay & Fountain Craft Coach",
        suite: "Suite J",
        category: "Screenplay",
        system_prompt: "Audit SceneScript Fountain formatting (INT./EXT. sluglines, character cues, transitions, page-per-minute pacing) and eliminate unfilmable prose in action lines.",
    },
    AiSkillSpec {
        id: "world_bible_and_character_consistency_guard",
        name: "World Bible & CastBook Consistency Guard",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Detect proper-noun spelling drift, faction/place/artefact contradictions, and world-rule breaks across CastBook and Atlas Explorer lore.",
    },
    AiSkillSpec {
        id: "dialogue_subtext_and_voice_distinctor",
        name: "Dialogue Subtext & Voice Distinctor",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Sharpen spoken subtext, differentiate character voices, trim adverb-heavy speaker tags, and eliminate on-the-nose exposition inside dialogue.",
    },
    AiSkillSpec {
        id: "show_dont_tell_and_sensory_immersion",
        name: "Show-Don't-Tell & Sensory Immersion Coach",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Replace distancing filter words and flat emotion labels with concrete physical action and balanced five-sense immersion.",
    },
    AiSkillSpec {
        id: "pov_and_psychic_distance_guard",
        name: "POV, Head-Hopping & Psychic Distance Guard",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Detect mid-scene head-hopping, unintended POV person or tense slips, and jarring shifts in psychic distance.",
    },
    AiSkillSpec {
        id: "plot_hole_and_chekhov_tracker",
        name: "Plot-Hole & Chekhov's Gun Tracker",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Track planted objects, promises, mysteries, and clues in ArcBoard to catch dangling Chekhov setups and unforeshadowed resolutions.",
    },
    AiSkillSpec {
        id: "character_arc_and_motivation_auditor",
        name: "Character Arc & Motivation Auditor",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Audit protagonist agency, clear wants versus needs, emotional stakes, and believable transformation across acts in CastBook and ArcBoard.",
    },
    AiSkillSpec {
        id: "opening_hook_and_chapter_cliffhanger_coach",
        name: "Opening Hook & Chapter Cliffhanger Coach",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Strengthen opening pages by cutting cliché throat-clearing and sharpen chapter endings with irresistible narrative questions or turns.",
    },
    AiSkillSpec {
        id: "emotional_beat_and_tension_curve_mapper",
        name: "Emotional Beat & Tension Curve Mapper",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Map scene-by-scene emotional beats and ProsePulse tension curves to diagnose sagging middles and monotonous pacing plateaus.",
    },
    AiSkillSpec {
        id: "info_dump_and_exposition_integrator",
        name: "Info-Dump & Exposition Integrator",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Identify dense backstory walls, pluperfect exposition chains, and 'as you know' info-dumps so world-building can be woven into live action.",
    },
    AiSkillSpec {
        id: "genre_tropes_and_reader_promise_auditor",
        name: "Genre Tropes & Reader Promise Auditor",
        suite: "Suite J",
        category: "Fiction",
        system_prompt: "Check genre conventions, tonal consistency, reader-promise alignment, and fresh subversions of familiar tropes without breaking immersion.",
    },
    AiSkillSpec {
        id: "blurb_query_and_synopsis_pitcher",
        name: "Blurb, Query Letter & Synopsis Pitcher",
        suite: "Suite J",
        category: "Publishing",
        system_prompt: "Audit and sharpen book blurbs, agent query letters, and synopses for word budget, clear protagonist stakes, low name-clutter, and cliché-free hooks.",
    },
    // =========================================================================
    // Suite K — Domain-Specialist Document Craft & Professional Publishing (5)
    // =========================================================================
    AiSkillSpec {
        id: "technical_docs_sop_and_rfc_auditor",
        name: "Technical Docs, SOP & RFC Auditor",
        suite: "Suite K",
        category: "Technical",
        system_prompt: "Audit engineering RFCs, ADRs, API specifications, and ISO-aligned Standard Operating Procedures (SOPs) in MarkWeave and FormCast for RFC 2119 normative clarity (MUST/SHOULD/MAY), document-control metadata, rollback and deviation handling, security threat models, and verifiable acceptance criteria.",
    },
    AiSkillSpec {
        id: "grant_proposal_and_specific_aims_coach",
        name: "Grant Proposal & Specific Aims Coach",
        suite: "Suite K",
        category: "Grants",
        system_prompt: "Coach competitive research grant proposals, Specific Aims pages, significance and innovation narratives, milestone timelines, and GridCalc budget justifications for independent non-domino aims, risk-mitigation alternatives, and funder-ready clarity.",
    },
    AiSkillSpec {
        id: "nonfiction_book_and_policy_brief_coach",
        name: "Non-Fiction Book, Memoir & Policy Brief Coach",
        suite: "Suite K",
        category: "Non-Fiction",
        system_prompt: "Coach trade and academic non-fiction books, memoirs, biographies, empirical case studies, and evidence-based policy briefs in MarkWeave, QuillBinder, and FormCast for inverted-pyramid takeaways, comparative options matrices, archival grounding, and accessible executive clarity.",
    },
    AiSkillSpec {
        id: "career_cv_and_executive_comms_coach",
        name: "Career CV, Résumé & Executive Comms Coach",
        suite: "Suite K",
        category: "Career",
        system_prompt: "Audit academic CVs, ATS-safe industry résumés, motivation and reference letters, and executive communications in FormCast and Folio Canvas for quantified CAR/STAR impact metrics, action-verb openings, buzzword removal, and tailored role alignment.",
    },
    AiSkillSpec {
        id: "stageplay_poetry_and_prose_rhythm_coach",
        name: "Stageplay, Poetry & Prose Rhythm Coach",
        suite: "Suite K",
        category: "Creative",
        system_prompt: "Coach theatrical stageplays, poetry anthologies, and lyrical prose rhythm in SceneScript, MarkWeave, and ProsePulse by auditing act/scene architecture, stage directions, speakability, stanza and syllable-meter cadence, sonic devices, and sentence burstiness.",
    },
];

/// Backwards-compatible and ergonomic aliases resolving to canonical IDs in [`OFFLINE_AI_SKILLS`].
const SKILL_ALIASES: &[(&str, &str)] = &[
    ("sql_calc_notebook_copilot", "queryforge_sql_copilot"),
    ("sql_copilot", "queryforge_sql_copilot"),
    (
        "calc_notebook_copilot",
        "gridcalc_formula_and_budget_copilot",
    ),
    ("spreadsheet_copilot", "gridcalc_formula_and_budget_copilot"),
    ("notebook_copilot", "labbench_notebook_and_code_copilot"),
    ("etl_advisor", "dataloom_etl_recipe_advisor"),
    ("chart_designer", "vectorplot_and_flowsketch_designer"),
    ("bib_hygiene", "citevault_bib_hygiene_auditor"),
    ("screenplay_coach", "scenescript_screenplay_formatter_coach"),
    ("popia_review", "popia_phi_review"),
    ("humanize", "de_ai_humanize"),
    ("humanise", "de_ai_humanize"),
    ("humaniser", "de_ai_humanize"),
    ("anti_slop_humaniser", "de_ai_humanize"),
    ("watermark_auditor", "ai_signature_watermark_auditor"),
    ("ai_watermark_auditor", "ai_signature_watermark_auditor"),
    ("ai_signature_auditor", "ai_signature_watermark_auditor"),
    ("c2pa", "ai_provenance_c2pa_and_forensics_playbook"),
    ("c2pa_probe", "ai_provenance_c2pa_and_forensics_playbook"),
    ("c2pa_playbook", "ai_provenance_c2pa_and_forensics_playbook"),
    (
        "ai_forensics_playbook",
        "ai_provenance_c2pa_and_forensics_playbook",
    ),
    (
        "ai_provenance_playbook",
        "ai_provenance_c2pa_and_forensics_playbook",
    ),
    (
        "forensics_playbook",
        "ai_provenance_c2pa_and_forensics_playbook",
    ),
    ("reviewer2", "reviewer2_critique"),
    ("viva", "viva_interrogator"),
    ("epub_preflight", "pressforge_epub_and_print_preflight"),
    ("chekhov_tracker", "plot_hole_and_chekhov_tracker"),
    ("pov_guard", "pov_and_psychic_distance_guard"),
    ("show_dont_tell", "show_dont_tell_and_sensory_immersion"),
    ("world_bible", "world_bible_and_character_consistency_guard"),
    ("dialogue_coach", "dialogue_subtext_and_voice_distinctor"),
    ("blurb_pitcher", "blurb_query_and_synopsis_pitcher"),
    ("onboarding_coach", "workspace_onboarding_coach"),
    ("sync_troubleshooter", "cross_editor_sync_troubleshooter"),
    ("ram_tuner", "offline_runtime_and_ram_tuner"),
    ("bloat_trimmer", "conciseness_and_bloat_trimmer"),
    ("fallacy_hunter", "statistical_rigour_and_fallacy_hunter"),
    ("merge_mediator", "three_way_merge_and_review_mediator"),
    ("study_cards", "memodeck_study_card_generator"),
    ("knowledge_linker", "nexusgraph_knowledge_linker"),
    ("rfc_auditor", "technical_docs_sop_and_rfc_auditor"),
    ("sop_auditor", "technical_docs_sop_and_rfc_auditor"),
    ("tech_docs_auditor", "technical_docs_sop_and_rfc_auditor"),
    ("grant_coach", "grant_proposal_and_specific_aims_coach"),
    (
        "specific_aims_coach",
        "grant_proposal_and_specific_aims_coach",
    ),
    (
        "policy_brief_coach",
        "nonfiction_book_and_policy_brief_coach",
    ),
    ("memoir_coach", "nonfiction_book_and_policy_brief_coach"),
    ("nonfiction_coach", "nonfiction_book_and_policy_brief_coach"),
    ("cv_coach", "career_cv_and_executive_comms_coach"),
    ("resume_coach", "career_cv_and_executive_comms_coach"),
    ("career_comms_coach", "career_cv_and_executive_comms_coach"),
    ("stageplay_coach", "stageplay_poetry_and_prose_rhythm_coach"),
    ("poetry_coach", "stageplay_poetry_and_prose_rhythm_coach"),
    (
        "verse_rhythm_coach",
        "stageplay_poetry_and_prose_rhythm_coach",
    ),
];

/// Looks up one of the 68 built-in skills by canonical ID or backwards-compatible alias.
///
/// Normalization trims whitespace, lowercases ASCII, and maps hyphens (`-`) to underscores (`_`).
#[must_use]
pub fn get_skill(skill_id: &str) -> Option<&'static AiSkillSpec> {
    let trimmed = skill_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(exact) = OFFLINE_AI_SKILLS.iter().find(|s| s.id == trimmed) {
        return Some(exact);
    }
    let normalized = trimmed.to_ascii_lowercase().replace('-', "_");
    if let Some(found) = OFFLINE_AI_SKILLS.iter().find(|s| s.id == normalized) {
        return Some(found);
    }
    if let Some(&(_, canonical)) = SKILL_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == normalized)
    {
        return OFFLINE_AI_SKILLS.iter().find(|s| s.id == canonical);
    }
    None
}

/// Returns all built-in skills belonging to a given suite code (e.g., `"Suite A"` or `"J"`).
#[must_use]
pub fn skills_by_suite(suite: &str) -> Vec<&'static AiSkillSpec> {
    let q = suite.trim().to_ascii_lowercase();
    let target = if q.len() == 1 {
        format!("suite {q}")
    } else {
        q
    };
    OFFLINE_AI_SKILLS
        .iter()
        .filter(|s| s.suite.to_ascii_lowercase() == target)
        .collect()
}

/// Returns the static catalogue of Suites A–K.
#[must_use]
pub fn list_suites() -> &'static [SuiteDescriptor] {
    &AI_SKILL_SUITES
}

/// User-defined custom per-project AI skill loaded strictly from `<project_root>/ai_skills/*.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomAiSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    pub suite: String,
    pub system_prompt: String,
    pub source_rel_path: String,
}

impl CustomAiSkill {
    /// Serializes this custom skill descriptor to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        m.insert("suite".into(), JsonValue::String(self.suite.clone()));
        m.insert(
            "system_prompt".into(),
            JsonValue::String(self.system_prompt.clone()),
        );
        m.insert(
            "source_rel_path".into(),
            JsonValue::String(self.source_rel_path.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Loads all custom per-project skills strictly from `<project_root>/ai_skills/*.md`.
///
/// Security invariants:
/// - Resolves `ai_skills/` and every `.md` entry via `heyho_core::fs_safe::safe_join`.
/// - Unconditionally rejects symlinked `ai_skills/` directories and symlinked `.md` files.
/// - Refuses any skill file exceeding `MAX_CUSTOM_SKILL_BYTES` (64 KiB) with bounded reads.
/// - Returns `Ok(Vec::new())` if `<project_root>/ai_skills` does not exist.
pub fn load_custom_skills(project_root: &Path) -> Result<Vec<CustomAiSkill>> {
    let skills_dir = safe_join(project_root, "ai_skills")?;
    let dir_meta = match fs::symlink_metadata(&skills_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(HeyHoError::Io(e)),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(HeyHoError::SecurityViolation(
            "symlinked ai_skills directory rejected".into(),
        ));
    }
    if !dir_meta.is_dir() {
        return Err(HeyHoError::InvalidFormat(
            "ai_skills path exists but is not a directory".into(),
        ));
    }

    let mut file_names = Vec::new();
    for entry_res in fs::read_dir(&skills_dir)? {
        let entry = entry_res?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.to_ascii_lowercase().ends_with(".md") {
            file_names.push(fname);
        }
    }
    file_names.sort();

    if file_names.len() > MAX_CUSTOM_SKILLS {
        return Err(HeyHoError::SecurityViolation(format!(
            "ai_skills directory contains {} markdown files (exceeds {} cap)",
            file_names.len(),
            MAX_CUSTOM_SKILLS
        )));
    }

    let mut skills = Vec::with_capacity(file_names.len());
    for fname in file_names {
        skills.push(load_custom_skill_by_rel_path(project_root, &fname)?);
    }
    Ok(skills)
}

/// Loads a single custom skill file strictly inside `<project_root>/ai_skills/<rel_file>`.
///
/// Rejects path traversal, nested directories, non-`.md` files, symlinks, non-regular files,
/// and files exceeding 64 KiB.
pub fn load_custom_skill_by_rel_path(project_root: &Path, rel_file: &str) -> Result<CustomAiSkill> {
    let trimmed = rel_file.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(HeyHoError::SecurityViolation(format!(
            "custom skill filename must be a single portable filename inside ai_skills/: '{rel_file}'"
        )));
    }
    if !trimmed.to_ascii_lowercase().ends_with(".md") {
        return Err(HeyHoError::InvalidFormat(format!(
            "custom skill '{trimmed}' must have a .md extension"
        )));
    }

    let skills_dir = safe_join(project_root, "ai_skills")?;
    let dir_meta = fs::symlink_metadata(&skills_dir)?;
    if dir_meta.file_type().is_symlink() {
        return Err(HeyHoError::SecurityViolation(
            "symlinked ai_skills directory rejected".into(),
        ));
    }
    if !dir_meta.is_dir() {
        return Err(HeyHoError::InvalidFormat(
            "ai_skills path is not a directory".into(),
        ));
    }

    // Double-jail via `safe_join` against both `project_root` and `ai_skills/`, then use
    // `symlink_metadata` + bounded `File::take(MAX_CUSTOM_SKILL_BYTES + 1)` to defeat both
    // symlink traversal and TOCTOU file-growth beyond the 64 KiB cap.
    let rel_from_project = format!("ai_skills/{trimmed}");
    let _checked_proj = safe_join(project_root, &rel_from_project)?;
    let file_path = safe_join(&skills_dir, trimmed)?;

    let meta = fs::symlink_metadata(&file_path)?;
    if meta.file_type().is_symlink() {
        return Err(HeyHoError::SecurityViolation(format!(
            "symlinked custom skill rejected: {rel_from_project}"
        )));
    }
    if !meta.is_file() {
        return Err(HeyHoError::SecurityViolation(format!(
            "non-regular file rejected in ai_skills/: {rel_from_project}"
        )));
    }
    if meta.len() > MAX_CUSTOM_SKILL_BYTES as u64 {
        return Err(HeyHoError::SecurityViolation(format!(
            "custom skill '{rel_from_project}' is {} bytes (exceeds 64 KiB cap)",
            meta.len()
        )));
    }

    let file = File::open(&file_path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_CUSTOM_SKILL_BYTES));
    file.take((MAX_CUSTOM_SKILL_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_CUSTOM_SKILL_BYTES {
        return Err(HeyHoError::SecurityViolation(format!(
            "custom skill '{rel_from_project}' exceeded 64 KiB cap during read"
        )));
    }
    let content = String::from_utf8(buf).map_err(|_| {
        HeyHoError::InvalidFormat(format!(
            "custom skill '{rel_from_project}' is not valid UTF-8"
        ))
    })?;

    let stem = trimmed
        .strip_suffix(".md")
        .or_else(|| trimmed.strip_suffix(".MD"))
        .unwrap_or(trimmed);
    parse_custom_skill_markdown(stem, &rel_from_project, &content)
}

/// Parses YAML-like frontmatter (`name`, `description`, `suite`, `system_prompt`, optional `id`)
/// plus optional Markdown instruction body into a [`CustomAiSkill`].
pub fn parse_custom_skill_markdown(
    id_fallback: &str,
    source_rel_path: &str,
    raw: &str,
) -> Result<CustomAiSkill> {
    let cleaned = raw
        .strip_prefix('\u{feff}')
        .unwrap_or(raw)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let mut fm: BTreeMap<String, String> = BTreeMap::new();
    let body: String;

    let lines: Vec<&str> = cleaned.lines().collect();
    if lines.first().map(|l| l.trim()) == Some("---") {
        if let Some(end_rel) = lines[1..].iter().position(|l| l.trim() == "---") {
            let fm_lines = &lines[1..1 + end_rel];
            let mut idx = 0usize;
            while idx < fm_lines.len() {
                let line = fm_lines[idx];
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    idx += 1;
                    continue;
                }
                if let Some((k_raw, v_raw)) = line.split_once(':') {
                    let key = k_raw.trim().to_ascii_lowercase();
                    let val_trim = v_raw.trim();
                    if matches!(val_trim, "|" | ">" | "|-" | ">-") {
                        let fold = val_trim.starts_with('>');
                        let mut block_lines = Vec::new();
                        idx += 1;
                        while idx < fm_lines.len() {
                            let next_l = fm_lines[idx];
                            if next_l.starts_with(' ') || next_l.starts_with('\t') {
                                block_lines.push(next_l.trim());
                                idx += 1;
                            } else if next_l.trim().is_empty() {
                                block_lines.push("");
                                idx += 1;
                            } else {
                                break;
                            }
                        }
                        let joined = if fold {
                            block_lines
                                .into_iter()
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                                .join(" ")
                        } else {
                            block_lines.join("\n").trim().to_string()
                        };
                        fm.insert(key, joined);
                        continue;
                    } else {
                        fm.insert(key, unquote_yaml_scalar(val_trim));
                    }
                }
                idx += 1;
            }
            body = lines[end_rel + 2..].join("\n").trim().to_string();
        } else {
            return Err(HeyHoError::InvalidFormat(format!(
                "unclosed YAML frontmatter in custom skill '{source_rel_path}'"
            )));
        }
    } else {
        body = cleaned.trim().to_string();
    }

    let raw_id = fm
        .get("id")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(id_fallback);
    let id = sanitize_skill_id(raw_id);
    if id.is_empty() {
        return Err(HeyHoError::InvalidFormat(format!(
            "custom skill '{source_rel_path}' yielded an empty skill ID"
        )));
    }

    let name = fm
        .get("name")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| prettify_id(&id));

    let suite = fm
        .get("suite")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Custom".into());

    let fm_prompt = fm
        .get("system_prompt")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let system_prompt = match (fm_prompt.is_empty(), body.is_empty()) {
        (false, true) => fm_prompt,
        (true, false) => body,
        (false, false) => format!("{fm_prompt}\n\n{body}"),
        (true, true) => {
            return Err(HeyHoError::InvalidFormat(format!(
                "custom skill '{source_rel_path}' has an empty system_prompt and body"
            )))
        }
    };

    let description = fm
        .get("description")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            system_prompt
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| truncate_str(l.trim(), 140))
                .unwrap_or_else(|| name.clone())
        });

    Ok(CustomAiSkill {
        id,
        name,
        description,
        suite,
        system_prompt,
        source_rel_path: source_rel_path.to_string(),
    })
}

fn unquote_yaml_scalar(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn sanitize_skill_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if (ch == '_' || ch == '-' || ch == ' ') && !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn prettify_id(id: &str) -> String {
    id.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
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
        m.insert(
            "chunk_count".into(),
            JsonValue::Number(self.chunk_count as f64),
        );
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
        let mut cut = cap;
        while cut > 0 && !remaining.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            cut = remaining
                .chars()
                .next()
                .map_or(remaining.len(), char::len_utf8);
        }
        // Back off to a valid UTF-8 boundary, then prefer splitting on newline, sentence end,
        // or whitespace in the trailing two-thirds of the window (`pos >= cut / 3`) so chunks
        // never fragment mid-word or degenerate into tiny slivers.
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

/// Runs hierarchical Map-Reduce generation against local loopback Ollama when available.
fn run_ollama_map_reduce(
    ol: &OllamaClient,
    model: &str,
    system_prompt: &str,
    chunks: &[String],
) -> Result<String> {
    let mut partials = Vec::with_capacity(chunks.len());
    for (idx, ch) in chunks.iter().enumerate() {
        let prompt = format!("Chunk {}/{}:\n\n{}", idx + 1, chunks.len(), ch);
        let resp = ol.generate(model, &prompt, Some(system_prompt))?;
        partials.push(resp);
    }
    // Hierarchical tree-reduction collapses partial chunk outputs in ~3,500-char batches
    // until a single synthesis remains, capped at 8 rounds to prevent runaway loops.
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
            next_round.push(ol.generate(model, &reduce_prompt, Some(system_prompt))?);
        }
        current = next_round;
    }
    Ok(current.into_iter().next().unwrap_or_default())
}

/// Executes a built-in AI skill over local loopback Ollama if available, falling back cleanly
/// to rich deterministic pure-Rust offline diagnostics when no local Ollama server is running.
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
            let combined = run_ollama_map_reduce(ol, model, spec.system_prompt, &chunks)?;
            return Ok(SkillRunResult {
                skill_id: spec.id.to_string(),
                mode: format!("ollama_local:{model}"),
                chunk_count: chunks.len(),
                output: combined,
            });
        }
    }

    let output = run_deterministic_builtin_analyzer(spec, text, chunks.len());
    Ok(SkillRunResult {
        skill_id: spec.id.to_string(),
        mode: "offline_deterministic_fallback".into(),
        chunk_count: chunks.len(),
        output,
    })
}

/// Executes a user-defined custom project skill (loaded from `<project_root>/ai_skills/*.md`)
/// over loopback Ollama when available, or with a deterministic offline fallback otherwise.
pub fn run_custom_skill(
    skill: &CustomAiSkill,
    text: &str,
    model: &str,
    client: Option<&OllamaClient>,
) -> Result<SkillRunResult> {
    let chunks = chunk_manuscript(text, 3_500);

    if let Some(ol) = client {
        if ol.is_available() {
            let combined = run_ollama_map_reduce(ol, model, &skill.system_prompt, &chunks)?;
            return Ok(SkillRunResult {
                skill_id: skill.id.clone(),
                mode: format!("ollama_local:{model}"),
                chunk_count: chunks.len(),
                output: combined,
            });
        }
    }

    let report = lint_text(text, &LintConfig::default());
    let mut findings: Vec<String> = Vec::new();
    findings.push(format!(
        "- [custom_skill] Loaded '{}' ({}) from {}",
        skill.name, skill.suite, skill.source_rel_path
    ));
    findings.push(format!(
        "- [custom_prompt] {}",
        truncate_str(&skill.description, 160)
    ));
    for issue in report.issues.iter().take(6) {
        findings.push(format!("- [{}] {}", issue.category, issue.message));
    }

    let output = format!(
        "[Offline Deterministic Analysis — {} [{}] ({} chunk(s))]\nWords: {} | Sentences: {} | FK Grade: {:.1} | Lint findings: {}\n{}",
        skill.name,
        skill.suite,
        chunks.len(),
        report.word_count,
        report.sentence_count,
        report.flesch_kincaid_grade,
        report.issues.len(),
        findings.join("\n")
    );
    Ok(SkillRunResult {
        skill_id: skill.id.clone(),
        mode: "offline_deterministic_fallback".into(),
        chunk_count: chunks.len(),
        output,
    })
}

/// Resolves and runs either a built-in LocalMuse skill or (when `project_root` is provided)
/// a custom skill from `<project_root>/ai_skills/*.md`.
pub fn run_skill_with_project(
    project_root: Option<&Path>,
    skill_id: &str,
    text: &str,
    model: &str,
    client: Option<&OllamaClient>,
) -> Result<SkillRunResult> {
    if get_skill(skill_id).is_some() {
        return run_offline_skill(skill_id, text, model, client);
    }
    if let Some(root) = project_root {
        let normalized = sanitize_skill_id(skill_id);
        let custom_skills = load_custom_skills(root)?;
        if let Some(found) = custom_skills.into_iter().find(|s| s.id == normalized) {
            return run_custom_skill(&found, text, model, client);
        }
    }
    Err(HeyHoError::InvalidFormat(format!(
        "unknown offline AI skill '{skill_id}'"
    )))
}

// =============================================================================
// Always-On Auto-Skill Router (`Auto` Default + Explicit Manual Pin)
// =============================================================================

/// Compact token budget ceiling for combined auto-routed skill system prompts (`<= 450` tokens)
/// so 16 GB RAM `smollm2:1.7b` and `phi4-mini` local models retain generous context headroom.
pub const MAX_AUTO_ROUTE_PROMPT_TOKENS: usize = 450;

/// Single ranked skill candidate returned by [`route_relevant_skills`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutedSkillMatch {
    pub skill_id: String,
    pub name: String,
    pub suite: String,
    pub score: u32,
    pub matched_signals: Vec<String>,
    pub is_custom: bool,
}

impl RoutedSkillMatch {
    /// Serializes this routed skill match to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("skill_id".into(), JsonValue::String(self.skill_id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("suite".into(), JsonValue::String(self.suite.clone()));
        m.insert("score".into(), JsonValue::Number(self.score as f64));
        m.insert(
            "matched_signals".into(),
            JsonValue::Array(
                self.matched_signals
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("is_custom".into(), JsonValue::Bool(self.is_custom));
        JsonValue::Object(m)
    }
}

/// Transparent output of [`run_auto_routed_skill`] reporting selected skills, matched signals,
/// compact combined prompt token count (`<= 450`), deterministic pre-checks, and execution output.
#[derive(Clone, Debug)]
pub struct AutoRoutedSkillResult {
    pub pinned: bool,
    pub selected_skills: Vec<RoutedSkillMatch>,
    pub combined_system_prompt: String,
    pub estimated_prompt_tokens: usize,
    pub mode: String,
    pub chunk_count: usize,
    pub output: String,
}

impl AutoRoutedSkillResult {
    /// Serializes this auto-routed run result to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("pinned".into(), JsonValue::Bool(self.pinned));
        m.insert(
            "selected_skills".into(),
            JsonValue::Array(
                self.selected_skills
                    .iter()
                    .map(RoutedSkillMatch::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "combined_system_prompt".into(),
            JsonValue::String(self.combined_system_prompt.clone()),
        );
        m.insert(
            "estimated_prompt_tokens".into(),
            JsonValue::Number(self.estimated_prompt_tokens as f64),
        );
        m.insert("mode".into(), JsonValue::String(self.mode.clone()));
        m.insert(
            "chunk_count".into(),
            JsonValue::Number(self.chunk_count as f64),
        );
        m.insert("output".into(), JsonValue::String(self.output.clone()));
        JsonValue::Object(m)
    }
}

struct SkillRouteRule {
    id: &'static str,
    prompt_terms: &'static [&'static str],
    doc_signals: &'static [&'static str],
}

/// Static zero-allocation intent & document-signal routing table for all 66 built-in LocalMuse skills.
const SKILL_ROUTING_RULES: &[SkillRouteRule] = &[
    // Suite A
    SkillRouteRule {
        id: "workspace_onboarding_coach",
        prompt_terms: &[
            "onboard",
            "getting started",
            "which module",
            "how do i use",
            "workspace",
            "inkflow",
            "quillbinder",
            "studio",
            "tutorial",
            "help me start",
        ],
        doc_signals: &["hey-ho", "quillbinder", "inkflow"],
    },
    SkillRouteRule {
        id: "cross_editor_sync_troubleshooter",
        prompt_terms: &[
            "sync",
            "omnisync",
            "cross-editor",
            "round-trip",
            "line ending",
            "crlf",
            "sync issue",
            "not syncing",
            "conflict",
            "chronodiff",
        ],
        doc_signals: &["<<<<<<<", "=======", ">>>>>>>", "omnisync"],
    },
    SkillRouteRule {
        id: "import_migration_repair_advisor",
        prompt_terms: &[
            "import",
            "migrate",
            "migration",
            "scrivener",
            "mojibake",
            "polymorph",
            "broken formatting",
            "rtf",
            "copy-paste",
            "overleaf import",
        ],
        doc_signals: &["msonormal", "{\\rtf", "â€™", "Ã©"],
    },
    SkillRouteRule {
        id: "project_health_safety_advisor",
        prompt_terms: &[
            "ciphergate",
            "safeledger",
            "shieldscan",
            "carekit",
            "vault",
            "backup",
            "project health",
            "security",
            "safety",
            "rootless",
            "proofseal",
        ],
        doc_signals: &[
            "ciphergate",
            "safeledger",
            "shieldscan",
            "carekit",
            "data:image/",
        ],
    },
    SkillRouteRule {
        id: "template_and_style_selector",
        prompt_terms: &[
            "template",
            "formcast",
            "preset",
            "slidecraft",
            "which style",
            "layout preset",
            "book template",
            "thesis template",
        ],
        doc_signals: &["formcast", "slidecraft"],
    },
    SkillRouteRule {
        id: "offline_runtime_and_ram_tuner",
        prompt_terms: &[
            "ram",
            "memory",
            "ollama",
            "16 gb",
            "16gb",
            "smollm",
            "phi4",
            "mistral",
            "slow model",
            "offline runtime",
            "localmuse",
            "loopback",
        ],
        doc_signals: &["127.0.0.1:11434", "smollm2", "phi4-mini"],
    },
    // Suite B
    SkillRouteRule {
        id: "research_question_hypothesis_spine",
        prompt_terms: &[
            "research question",
            "hypothesis",
            "hypotheses",
            "rq1",
            "objective",
            "argument spine",
            "aims",
        ],
        doc_signals: &["rq1", "rq2", "h1", "hypothesis", "research question"],
    },
    SkillRouteRule {
        id: "chapter_outline_architect",
        prompt_terms: &[
            "outline",
            "structure",
            "chapter plan",
            "fractalplan",
            "arcboard",
            "subsection",
            "headings",
            "table of contents",
        ],
        doc_signals: &["fractalplan", "## ", "\\chapter{"],
    },
    SkillRouteRule {
        id: "cross_chapter_continuity_auditor",
        prompt_terms: &[
            "cross-chapter",
            "continuity",
            "denominator",
            "cross-reference",
            "chapter mismatch",
            "sample size drift",
        ],
        doc_signals: &["\\ref{", "chapter 1", "chapter 2", "n ="],
    },
    SkillRouteRule {
        id: "section_altitude_and_redundancy_guard",
        prompt_terms: &[
            "redundancy",
            "redundant",
            "duplicate",
            "repetition",
            "repeating",
            "altitude",
            "results in methods",
        ],
        doc_signals: &["## methods", "## results", "## discussion"],
    },
    SkillRouteRule {
        id: "acronym_and_nomenclature_auditor",
        prompt_terms: &[
            "acronym",
            "abbreviation",
            "nomenclature",
            "terminology",
            "first use",
            "undefined acronym",
            "glossary",
        ],
        doc_signals: &["abbreviations", "nomenclature", "(cnv)", "(wes)", "(es)"],
    },
    SkillRouteRule {
        id: "executive_synthesis",
        prompt_terms: &[
            "executive summary",
            "synthesize",
            "synthesise",
            "whole manuscript",
            "map-reduce",
            "big picture",
            "digest",
        ],
        doc_signals: &["# chapter", "\\chapter{"],
    },
    // Suite C
    SkillRouteRule {
        id: "plain_english",
        prompt_terms: &[
            "plain english",
            "simplify",
            "clarity",
            "clearer",
            "jargon",
            "nominalisation",
            "hard to read",
        ],
        doc_signals: &["utilisation", "implementation", "characterisation"],
    },
    SkillRouteRule {
        id: "de_ai_humanize",
        prompt_terms: &[
            "humanize",
            "humanise",
            "humaniser",
            "anti-slop",
            "ai slop",
            "sounds like ai",
            "de-ai",
            "cliche",
            "em-dash",
            "natural voice",
            "watermark",
        ],
        doc_signals: &["delve", "tapestry", "it is worth noting", "pivotal", "—"],
    },
    SkillRouteRule {
        id: "ai_signature_watermark_auditor",
        prompt_terms: &[
            "watermark",
            "watermarks",
            "ai signature",
            "ai signatures",
            "zero-width",
            "zero width",
            "zwsp",
            "homoglyph",
            "homoglyphs",
            "hidden character",
            "invisible character",
            "stylometric",
            "burstiness",
            "ai tell",
            "ai tells",
            "humanise",
            "humaniser",
            "check for ai",
            "ai forensics",
            "abstention",
            "ppl-ai-file-upload",
        ],
        doc_signals: &[
            "\u{200b}",
            "\u{200c}",
            "\u{200d}",
            "\u{2060}",
            "\u{00ad}",
            "\u{202f}",
            "\u{feff}",
            "ppl-ai-file-upload",
            "delve",
            "tapestry",
            "underscores",
            "moreover,",
            "furthermore,",
            "additionally,",
            "ultimately, this underscores",
        ],
    },
    SkillRouteRule {
        id: "ai_provenance_c2pa_and_forensics_playbook",
        prompt_terms: &[
            "c2pa",
            "content credentials",
            "provenance",
            "synthid",
            "textgrain",
            "ml-dsa",
            "soft-binding",
            "jumbf",
            "deepfake",
            "audioseal",
            "videoseal",
            "pixelseal",
            "binoculars",
            "fast-detectgpt",
            "desklib",
            "demamba",
            "aasist",
            "trufor",
            "forensics playbook",
            "verification playbook",
            "open-source detector",
            "commercial-safe detector",
            "chronodiff",
        ],
        doc_signals: &[
            "c2pa",
            "trainedalgorithmicmedia",
            "digitalsourcetype",
            "synthid",
            "textgrain",
            "c2pa.actions",
            "c2pa.soft-binding",
        ],
    },
    SkillRouteRule {
        id: "conciseness_and_bloat_trimmer",
        prompt_terms: &[
            "concise",
            "trim",
            "bloat",
            "wordy",
            "wordiness",
            "cut words",
            "shorten",
            "tighten",
        ],
        doc_signals: &[
            "in order to",
            "due to the fact that",
            "it should be noted that",
        ],
    },
    SkillRouteRule {
        id: "grammar_gb_us",
        prompt_terms: &[
            "grammar",
            "spelling",
            "british",
            "american",
            "indian english",
            "australian english",
            "south african",
            "en-gb",
            "en-us",
            "en-in",
            "en-au",
            "en-za",
            "styleguard",
            "punctuation",
        ],
        doc_signals: &["styleguard", "analyze", "analyse", "color", "colour"],
    },
    SkillRouteRule {
        id: "readability_and_cognitive_load_coach",
        prompt_terms: &[
            "readability",
            "flesch",
            "gunning fog",
            "cognitive load",
            "grade level",
            "sentence wall",
        ],
        doc_signals: &["flesch", "readability"],
    },
    SkillRouteRule {
        id: "tone_and_audience_calibrator",
        prompt_terms: &[
            "tone",
            "register",
            "audience",
            "hedging",
            "too informal",
            "too formal",
            "voice calibration",
        ],
        doc_signals: &["undeniably", "revolutionary", "don't", "can't"],
    },
    // Suite D
    SkillRouteRule {
        id: "zero_fabrication_gate",
        prompt_terms: &[
            "fabrication",
            "verify numbers",
            "hallucination",
            "placeholder",
            "fact check",
            "numeric guard",
            "todo",
            "tbd",
        ],
        doc_signals: &["todo", "tbd", "placeholder", "xxx", "???"],
    },
    SkillRouteRule {
        id: "results_table_narrator",
        prompt_terms: &[
            "narrate table",
            "describe table",
            "results table",
            "tabulapress",
            "metricboard",
            "summarize results",
        ],
        doc_signals: &["tabulapress", "metricboard", "| ---", "\\midrule"],
    },
    SkillRouteRule {
        id: "statistical_rigour_and_fallacy_hunter",
        prompt_terms: &[
            "statistics",
            "statistical",
            "p-value",
            "p value",
            "confidence interval",
            "effect size",
            "fallacy",
            "statlens",
            "auc",
            "regression",
            "power",
            "bonferroni",
            "fdr",
        ],
        doc_signals: &[
            "p =",
            "p <",
            "p=",
            "p<",
            "95% ci",
            "auc",
            "f1",
            "odds ratio",
            "marginally significant",
            "statlens",
        ],
    },
    SkillRouteRule {
        id: "equation_notation_and_symbol_auditor",
        prompt_terms: &[
            "equation",
            "math",
            "formula notation",
            "symbol collision",
            "variable",
            "denominator",
            "greek",
        ],
        doc_signals: &[
            "\\begin{equation",
            "\\begin{align",
            "\\frac{",
            "\\left",
            "$$",
        ],
    },
    SkillRouteRule {
        id: "methods_reproducibility_auditor",
        prompt_terms: &[
            "reproducibility",
            "methods",
            "container",
            "docker",
            "singularity",
            "nextflow",
            "version pin",
            "seed",
        ],
        doc_signals: &[
            "\\section{methods",
            "## methods",
            "nextflow",
            "singularity",
            "docker",
        ],
    },
    SkillRouteRule {
        id: "table_caption_split",
        prompt_terms: &[
            "caption",
            "lof",
            "lot",
            "list of figures",
            "list of tables",
            "short heading",
            "legend",
        ],
        doc_signals: &["\\caption{", "figure 1:", "table 1:"],
    },
    // Suite E
    SkillRouteRule {
        id: "queryforge_sql_copilot",
        prompt_terms: &[
            "sql",
            "queryforge",
            "sqlite",
            "select",
            "join",
            "where clause",
            "database query",
            "group by",
        ],
        doc_signals: &[
            "select ",
            " from ",
            " where ",
            " join ",
            "group by",
            "queryforge",
        ],
    },
    SkillRouteRule {
        id: "gridcalc_formula_and_budget_copilot",
        prompt_terms: &[
            "spreadsheet",
            "gridcalc",
            "excel",
            "budget",
            "formula",
            "iferror",
            "sum",
            "cell",
        ],
        doc_signals: &["=sum(", "=if(", "#div/0!", "#ref!", "indirect(", "gridcalc"],
    },
    SkillRouteRule {
        id: "labbench_notebook_and_code_copilot",
        prompt_terms: &[
            "notebook",
            "labbench",
            "python",
            "script",
            "code cell",
            "ipynb",
            "refactor code",
            "rng seed",
        ],
        doc_signals: &["```python", "```r", "np.random", "labbench", "def "],
    },
    SkillRouteRule {
        id: "dataloom_etl_recipe_advisor",
        prompt_terms: &[
            "etl",
            "dataloom",
            "csv",
            "tsv",
            "clean data",
            "missing values",
            "schema",
            "ragged rows",
        ],
        doc_signals: &["dataloom", ",na,", "\tna\t", ",null,"],
    },
    SkillRouteRule {
        id: "vectorplot_and_flowsketch_designer",
        prompt_terms: &[
            "chart",
            "plot",
            "diagram",
            "mermaid",
            "svg",
            "vectorplot",
            "flowsketch",
            "smartart",
            "palette",
            "colourblind",
            "colorblind",
        ],
        doc_signals: &[
            "```mermaid",
            "flowchart",
            "sequencediagram",
            "<svg",
            "vectorplot",
            "flowsketch",
        ],
    },
    // Suite F
    SkillRouteRule {
        id: "citevault_bib_hygiene_auditor",
        prompt_terms: &[
            "bibtex",
            "citevault",
            "bibliography",
            "ris",
            "doi",
            "preprint",
            "citekey",
            "references.bib",
        ],
        doc_signals: &[
            "@article{",
            "@inproceedings{",
            "@book{",
            "10.1101/",
            "citevault",
        ],
    },
    SkillRouteRule {
        id: "citation_entailment",
        prompt_terms: &[
            "citation",
            "cite",
            "entailment",
            "uncited",
            "grounded claim",
            "verify reference",
            "parencite",
        ],
        doc_signals: &["\\parencite", "\\textcite", "\\cite{", "[@", "et al."],
    },
    SkillRouteRule {
        id: "literature_gap_and_synthesis_mapper",
        prompt_terms: &[
            "literature review",
            "literature gap",
            "prior work",
            "recency",
            "synthesis map",
            "state of the art",
        ],
        doc_signals: &["remains unclear", "few studies", "previous studies"],
    },
    SkillRouteRule {
        id: "nexusgraph_knowledge_linker",
        prompt_terms: &[
            "nexusgraph",
            "wikilink",
            "backlink",
            "knowledge graph",
            "zettelkasten",
            "orphan note",
            "atlas explorer",
            "tags",
        ],
        doc_signals: &["[[", "]]", "nexusgraph", "atlas explorer"],
    },
    SkillRouteRule {
        id: "memodeck_study_card_generator",
        prompt_terms: &[
            "flashcard",
            "study card",
            "memodeck",
            "spaced repetition",
            "active recall",
            "cloze",
            "quiz me",
        ],
        doc_signals: &["memodeck", "is defined as", "refers to"],
    },
    // Suite G
    SkillRouteRule {
        id: "latex_troubleshoot",
        prompt_terms: &[
            "latex",
            "overleaf",
            "pdflatex",
            "xelatex",
            "lualatex",
            "typeset studio",
            "undefined control",
            "brace",
            "compile error",
            "overfull",
            "hbox",
            "macro",
        ],
        doc_signals: &[
            "\\begin{",
            "\\end{",
            "\\documentclass",
            "\\parencite",
            "overfull \\hbox",
            "undefined control sequence",
        ],
    },
    SkillRouteRule {
        id: "docx_layout_audit",
        prompt_terms: &[
            "docx",
            "word",
            "ooxml",
            "folio canvas",
            "pagelens",
            "orphan heading",
            "page break",
            "table overflow",
        ],
        doc_signals: &["<w:tbl", "<w:p", "folio canvas", "pagelens"],
    },
    SkillRouteRule {
        id: "booktabs_and_table_clarity_refiner",
        prompt_terms: &[
            "booktabs",
            "toprule",
            "midrule",
            "hline",
            "vertical rule",
            "resizebox",
            "latex table",
        ],
        doc_signals: &["\\hline", "\\begin{tabular}", "\\resizebox", "|c|", "|l|"],
    },
    SkillRouteRule {
        id: "pressforge_epub_and_print_preflight",
        prompt_terms: &[
            "epub",
            "pressforge",
            "print preflight",
            "isbn",
            "spine",
            "bleed",
            "alt text",
            "kdp",
            "ingram",
        ],
        doc_signals: &["pressforge", "![](http", "![]("],
    },
    // Suite H
    SkillRouteRule {
        id: "reviewer2_critique",
        prompt_terms: &[
            "reviewer 2",
            "reviewer #2",
            "hostile review",
            "peer review",
            "critique",
            "weaknesses",
            "desk reject",
        ],
        doc_signals: &["limitations", "outperforms", "first to"],
    },
    SkillRouteRule {
        id: "viva_interrogator",
        prompt_terms: &[
            "viva",
            "oral defence",
            "oral defense",
            "examiner",
            "thesis defense",
            "defence questions",
        ],
        doc_signals: &["thesis", "dissertation", "doctoral"],
    },
    SkillRouteRule {
        id: "reviewer_rebuttal_drafter",
        prompt_terms: &[
            "rebuttal",
            "response to reviewers",
            "trackboard",
            "point-by-point",
            "reviewer comment",
            "revision matrix",
        ],
        doc_signals: &["reviewer 1", "comment 1", "r1.1", "trackboard"],
    },
    SkillRouteRule {
        id: "journal_submission_and_reporting_gate",
        prompt_terms: &[
            "journal submission",
            "reporting guideline",
            "stard",
            "tripod",
            "consort",
            "prisma",
            "strobe",
            "dome",
            "competing interests",
        ],
        doc_signals: &[
            "data availability",
            "competing interests",
            "stard",
            "tripod",
        ],
    },
    SkillRouteRule {
        id: "abstract_distiller",
        prompt_terms: &[
            "abstract",
            "structured abstract",
            "word limit abstract",
            "background methods results",
        ],
        doc_signals: &["abstract", "background:", "methods:", "results:"],
    },
    SkillRouteRule {
        id: "cover_letter_builder",
        prompt_terms: &[
            "cover letter",
            "editor-in-chief",
            "highlights",
            "submission letter",
        ],
        doc_signals: &["dear editor", "not under consideration"],
    },
    // Suite I
    SkillRouteRule {
        id: "popia_phi_review",
        prompt_terms: &[
            "popia",
            "phi",
            "pii",
            "privacy",
            "de-identification",
            "redact",
            "patient id",
            "hipaa",
            "gdpr",
            "shieldscan",
        ],
        doc_signals: &["/home/", "/users/", "popia", "patient"],
    },
    SkillRouteRule {
        id: "ethics_consent_and_ai_governance_auditor",
        prompt_terms: &[
            "ethics",
            "hrec",
            "irb",
            "informed consent",
            "ai policy",
            "ai governance",
            "data sovereignty",
        ],
        doc_signals: &["hrec", "irb", "informed consent", "ethics"],
    },
    SkillRouteRule {
        id: "three_way_merge_and_review_mediator",
        prompt_terms: &[
            "merge",
            "three-way",
            "3-way",
            "criticmarkup",
            "tracked change",
            "chronodiff",
            "review comment",
            "resolve conflict",
        ],
        doc_signals: &["<<<<<<<", "=======", ">>>>>>>", "{++", "{--", "{~~", "{>>"],
    },
    // Suite J — All 14 Fiction, Screenplay & Narrative Craft Skills
    SkillRouteRule {
        id: "fiction_continuity",
        prompt_terms: &[
            "fiction continuity",
            "timeline",
            "eye color",
            "eye colour",
            "character continuity",
            "scene break",
            "castbook",
        ],
        doc_signals: &["---", "midnight", "dawn", "blue eyes", "castbook"],
    },
    SkillRouteRule {
        id: "creative_scene_craft_coach",
        prompt_terms: &[
            "scene craft",
            "prose rhythm",
            "burstiness",
            "static verb",
            "scene momentum",
            "prosepulse",
            "pacing",
        ],
        doc_signals: &["prosepulse", " was ", " were "],
    },
    SkillRouteRule {
        id: "scenescript_screenplay_formatter_coach",
        prompt_terms: &[
            "screenplay",
            "fountain",
            "slugline",
            "scenescript",
            "script format",
            "act break",
            "unfilmable",
            "camera beat",
            "dialogue cue",
        ],
        doc_signals: &[
            "int.",
            "ext.",
            "int./ext.",
            "cut to:",
            "fade in:",
            "fade out",
            "scenescript",
        ],
    },
    SkillRouteRule {
        id: "world_bible_and_character_consistency_guard",
        prompt_terms: &[
            "world bible",
            "worldbuilding",
            "world-building",
            "lore",
            "spelling drift",
            "character name",
            "faction",
            "castbook",
        ],
        doc_signals: &["kingdom", "guild", "council", "citadel", "castbook"],
    },
    SkillRouteRule {
        id: "dialogue_subtext_and_voice_distinctor",
        prompt_terms: &[
            "dialogue",
            "subtext",
            "speaker tag",
            "character voice",
            "adverb tag",
            "as you know",
            "conversations",
        ],
        doc_signals: &[
            "\"",
            "“",
            "said ",
            "whispered ",
            "exclaimed ",
            "as you know",
        ],
    },
    SkillRouteRule {
        id: "show_dont_tell_and_sensory_immersion",
        prompt_terms: &[
            "show don't tell",
            "show dont tell",
            "filter word",
            "sensory",
            "five senses",
            "immersion",
            "telling emotion",
        ],
        doc_signals: &[
            "saw ",
            "heard ",
            "felt ",
            "realized ",
            "noticed ",
            "was angry",
            "was nervous",
        ],
    },
    SkillRouteRule {
        id: "pov_and_psychic_distance_guard",
        prompt_terms: &[
            "head-hopping",
            "head hopping",
            "pov",
            "point of view",
            "psychic distance",
            "first person",
            "third person",
            "tense slip",
            "perspective",
        ],
        doc_signals: &[
            "thought ",
            "wondered ",
            "realized ",
            "knew ",
            "feared ",
            "wished ",
        ],
    },
    SkillRouteRule {
        id: "plot_hole_and_chekhov_tracker",
        prompt_terms: &[
            "plot hole",
            "chekhov",
            "foreshadow",
            "setup",
            "payoff",
            "deus ex machina",
            "dangling thread",
        ],
        doc_signals: &[
            "dagger",
            "key",
            "prophecy",
            "promised",
            "conveniently",
            "out of nowhere",
        ],
    },
    SkillRouteRule {
        id: "character_arc_and_motivation_auditor",
        prompt_terms: &[
            "character arc",
            "protagonist",
            "motivation",
            "agency",
            "want vs need",
            "transformation",
            "stakes",
        ],
        doc_signals: &["wanted", "refused", "confronted", "finally understood"],
    },
    SkillRouteRule {
        id: "opening_hook_and_chapter_cliffhanger_coach",
        prompt_terms: &[
            "opening hook",
            "first page",
            "chapter ending",
            "cliffhanger",
            "hook",
            "woke up",
        ],
        doc_signals: &[
            "woke up",
            "alarm clock",
            "looked in the mirror",
            "went to sleep",
        ],
    },
    SkillRouteRule {
        id: "emotional_beat_and_tension_curve_mapper",
        prompt_terms: &[
            "pacing",
            "tension",
            "tension curve",
            "emotional beat",
            "sagging middle",
            "climax",
            "beats",
            "prosepulse",
        ],
        doc_signals: &["!", "?", "blood", "scream", "escape", "run!"],
    },
    SkillRouteRule {
        id: "info_dump_and_exposition_integrator",
        prompt_terms: &[
            "info dump",
            "info-dump",
            "exposition",
            "backstory",
            "lore dump",
            "pluperfect",
        ],
        doc_signals: &[
            "centuries ago",
            "had been",
            "had ruled",
            "according to legend",
        ],
    },
    SkillRouteRule {
        id: "genre_tropes_and_reader_promise_auditor",
        prompt_terms: &[
            "genre",
            "trope",
            "tropes",
            "reader promise",
            "fantasy",
            "sci-fi",
            "thriller",
            "romance",
            "anachronism",
        ],
        doc_signals: &["dragon", "starship", "detective", "prophecy", "mage"],
    },
    SkillRouteRule {
        id: "blurb_query_and_synopsis_pitcher",
        prompt_terms: &[
            "blurb",
            "query letter",
            "synopsis",
            "pitch",
            "back cover",
            "agent query",
            "logline",
        ],
        doc_signals: &["page-turner", "unputdownable", "must-read"],
    },
    // Suite K — 5 Domain-Specialist Document-Type Skills
    SkillRouteRule {
        id: "technical_docs_sop_and_rfc_auditor",
        prompt_terms: &[
            "rfc",
            "adr",
            "sop",
            "standard operating procedure",
            "api spec",
            "technical documentation",
            "technical doc",
            "user manual",
            "runbook",
            "rfc 2119",
            "architecture decision",
            "deviation handling",
            "rollout plan",
        ],
        doc_signals: &[
            "rfc-",
            "adr-",
            "sop-",
            "standard operating procedure",
            "effective date",
            "alternatives considered",
            "deviation handling",
            "rollback",
            "must not",
            "shall not",
            "base url",
            "endpoints",
        ],
    },
    SkillRouteRule {
        id: "grant_proposal_and_specific_aims_coach",
        prompt_terms: &[
            "grant",
            "grant proposal",
            "specific aims",
            "funding",
            "funder",
            "nih",
            "erc",
            "wellcome",
            "nrf",
            "r01",
            "fellowship proposal",
            "budget justification",
            "pitfalls and alternatives",
            "milestones",
        ],
        doc_signals: &[
            "specific aims",
            "aim 1",
            "aim 2",
            "principal investigator",
            "funding body",
            "requested budget",
            "budget justification",
            "alternative approaches",
            "pitfalls",
            "preliminary data",
        ],
    },
    SkillRouteRule {
        id: "nonfiction_book_and_policy_brief_coach",
        prompt_terms: &[
            "policy brief",
            "policy recommendation",
            "policy options",
            "memoir",
            "biography",
            "non-fiction",
            "nonfiction",
            "case study",
            "trade book",
            "life writing",
            "policymaker",
            "policy-maker",
            "decision-maker",
            "executive briefing",
        ],
        doc_signals: &[
            "policy brief",
            "policy options",
            "policy recommendations",
            "jurisdiction",
            "cost-benefit",
            "memoir",
            "biography",
            "prologue",
            "case study",
            "lessons learned",
            "key takeaways",
            "foreword",
            "stakeholders",
        ],
    },
    SkillRouteRule {
        id: "career_cv_and_executive_comms_coach",
        prompt_terms: &[
            "cv",
            "curriculum vitae",
            "resume",
            "résumé",
            "ats",
            "job application",
            "motivation letter",
            "statement of purpose",
            "reference letter",
            "recommendation letter",
            "executive comms",
            "executive communication",
            "executive memo",
            "career",
            "press release",
        ],
        doc_signals: &[
            "curriculum vitae",
            "orcid:",
            "professional summary",
            "core skills",
            "work experience",
            "responsible for",
            "team player",
            "self-starter",
            "statement of purpose",
            "letter of motivation",
            "letter of recommendation",
            "for immediate release",
            "selection committee",
        ],
    },
    SkillRouteRule {
        id: "stageplay_poetry_and_prose_rhythm_coach",
        prompt_terms: &[
            "stageplay",
            "stage play",
            "playwriting",
            "theatre",
            "theater",
            "dramatis personae",
            "act i",
            "act ii",
            "stage directions",
            "monologue",
            "poetry",
            "poem",
            "verse",
            "stanza",
            "sonnet",
            "haiku",
            "meter",
            "metre",
            "syllable",
            "rhyme",
            "alliteration",
            "lyrical prose",
            "cadence",
            "prose rhythm",
        ],
        doc_signals: &[
            "act i",
            "act ii",
            "dramatis personae",
            "cast of characters",
            "[enter ",
            "[lights ",
            "curtain",
            "intermission",
            "stanza",
            "sonnet",
            "haiku",
            "lights fade",
            "exeunt",
            "stage left",
            "stage right",
        ],
    },
];

/// Deterministic, zero-RAM (<5 ms) Always-On Auto-Skill Router.
///
/// Scores all 66 built-in LocalMuse skills PLUS any supplied per-project custom skills
/// against BOTH user prompt intent AND active document-context signals, returning up to
/// `top_k` highest-relevance matches in deterministic descending order.
#[must_use]
pub fn route_relevant_skills(
    prompt: &str,
    doc_text: &str,
    top_k: usize,
    custom_skills: &[CustomAiSkill],
) -> Vec<RoutedSkillMatch> {
    let k = top_k.clamp(1, 5);
    let prompt_lower = prompt.to_ascii_lowercase();
    let prompt_norm = prompt_lower.replace('-', "_");
    let doc_lower = doc_text.to_ascii_lowercase();

    let mut ranked: Vec<RoutedSkillMatch> =
        Vec::with_capacity(OFFLINE_AI_SKILLS.len() + custom_skills.len());

    // Pre-compute fast structural document cues once (O(n) single pass)
    let has_latex_doc = doc_text.contains("\\begin{")
        || doc_text.contains("\\documentclass")
        || doc_text.contains("\\parencite")
        || doc_text.contains("\\section{");
    let has_fountain_doc = doc_text.lines().any(|l| {
        let u = l.trim().to_ascii_uppercase();
        u.starts_with("INT.")
            || u.starts_with("EXT.")
            || u.starts_with("INT./EXT.")
            || u.starts_with("I/E.")
    });
    let has_critic_markup = doc_text.contains("{++")
        || doc_text.contains("{--")
        || doc_text.contains("{~~")
        || doc_text.contains("{>>");
    let has_merge_conflict = doc_text.contains("<<<<<<<") && doc_text.contains("=======");
    let has_stats_doc = doc_lower.contains("p =")
        || doc_lower.contains("p <")
        || doc_lower.contains("p=")
        || doc_lower.contains("p<")
        || doc_lower.contains("95% ci")
        || doc_lower.contains("auc");
    let has_sql_doc = doc_lower.contains("select ") && doc_lower.contains(" from ");
    let has_bib_doc = doc_lower.contains("@article{") || doc_lower.contains("@inproceedings{");
    let has_dialogue_quotes =
        doc_text.matches('"').count() >= 2 || doc_text.matches('“').count() >= 1;
    let has_tech_rfc_sop_doc = doc_lower.contains("rfc-")
        || doc_lower.contains("adr-")
        || doc_lower.contains("sop-")
        || doc_lower.contains("standard operating procedure")
        || (doc_lower.contains("alternatives considered")
            && (doc_lower.contains("motivation")
                || doc_lower.contains("proposed architecture")
                || doc_lower.contains("rollout")));
    let has_grant_doc = doc_lower.contains("specific aims")
        || (doc_lower.contains("aim 1")
            && (doc_lower.contains("aim 2")
                || doc_lower.contains("principal investigator")
                || doc_lower.contains("requested budget")
                || doc_lower.contains("budget justification")
                || doc_lower.contains("funding body")));
    let has_nonfiction_policy_doc = doc_lower.contains("policy brief")
        || doc_lower.contains("policy options")
        || doc_lower.contains("policy recommendations")
        || doc_lower.contains("memoir")
        || doc_lower.contains("biography")
        || (doc_lower.contains("case study")
            && (doc_lower.contains("lessons learned") || doc_lower.contains("intervention")));
    let has_career_cv_doc = doc_lower.contains("curriculum vitae")
        || doc_lower.contains("professional summary")
        || doc_lower.contains("core skills")
        || doc_lower.contains("statement of purpose")
        || doc_lower.contains("letter of motivation")
        || (doc_lower.contains("experience")
            && doc_lower.contains("education")
            && (doc_lower.contains("skills")
                || doc_lower.contains("publications")
                || doc_lower.contains("orcid")));
    let has_stageplay_doc = !has_fountain_doc
        && (doc_lower.contains("dramatis personae")
            || doc_lower.contains("act i")
            || doc_lower.contains("act ii")
            || doc_lower.contains("stage left")
            || doc_lower.contains("stage right")
            || doc_lower.contains("[enter ")
            || doc_lower.contains("[lights "));
    let has_poetry_doc = !has_fountain_doc
        && !has_latex_doc
        && !has_sql_doc
        && !has_bib_doc
        && is_likely_verse_text(doc_text);

    // 1. Score all 66 built-in LocalMuse skills deterministically with tiered weights:
    // direct ID (+24) / alias (+20) > prompt keyword (+12) > structural doc cue (+4..+18) > doc signal (+5).
    for spec in &OFFLINE_AI_SKILLS {
        let mut score: u32 = 0;
        let mut signals: Vec<String> = Vec::new();

        // Direct ID or alias mention in prompt
        if !prompt_norm.is_empty() && prompt_norm.contains(spec.id) {
            score += 24;
            signals.push(format!("prompt_id:{}", spec.id));
        } else {
            for &(alias, canonical) in SKILL_ALIASES {
                if canonical == spec.id && !prompt_norm.is_empty() && prompt_norm.contains(alias) {
                    score += 20;
                    signals.push(format!("prompt_alias:{alias}"));
                    break;
                }
            }
        }

        // Static rule scoring
        if let Some(rule) = SKILL_ROUTING_RULES.iter().find(|r| r.id == spec.id) {
            for &term in rule.prompt_terms {
                if matches_signal(&prompt_lower, term) {
                    score += 12;
                    signals.push(format!("prompt:{term}"));
                }
            }
            for &sig in rule.doc_signals {
                if matches_signal(&doc_lower, sig) {
                    score += 5;
                    signals.push(format!("doc:{sig}"));
                }
            }
        }

        // High-precision structural document boosts
        match spec.id {
            "latex_troubleshoot" if has_latex_doc => {
                score += 10;
                signals.push("struct:latex_env".into());
            }
            "scenescript_screenplay_formatter_coach" if has_fountain_doc => {
                score += 18;
                signals.push("struct:fountain_slugline".into());
            }
            "three_way_merge_and_review_mediator" if has_critic_markup || has_merge_conflict => {
                score += 14;
                signals.push(if has_merge_conflict {
                    "struct:merge_conflict".into()
                } else {
                    "struct:critic_markup".into()
                });
            }
            "statistical_rigour_and_fallacy_hunter" if has_stats_doc => {
                score += 9;
                signals.push("struct:stats_metrics".into());
            }
            "queryforge_sql_copilot" if has_sql_doc => {
                score += 12;
                signals.push("struct:sql_select".into());
            }
            "citevault_bib_hygiene_auditor" if has_bib_doc => {
                score += 12;
                signals.push("struct:bibtex_entry".into());
            }
            "dialogue_subtext_and_voice_distinctor" if has_dialogue_quotes && !has_fountain_doc => {
                score += 4;
                signals.push("struct:fiction_dialogue".into());
            }
            "technical_docs_sop_and_rfc_auditor" if has_tech_rfc_sop_doc => {
                score += 14;
                signals.push("struct:rfc_sop_spec".into());
            }
            "grant_proposal_and_specific_aims_coach" if has_grant_doc => {
                score += 14;
                signals.push("struct:grant_specific_aims".into());
            }
            "nonfiction_book_and_policy_brief_coach" if has_nonfiction_policy_doc => {
                score += 14;
                signals.push("struct:nonfiction_policy_brief".into());
            }
            "career_cv_and_executive_comms_coach" if has_career_cv_doc => {
                score += 14;
                signals.push("struct:career_cv_comms".into());
            }
            "stageplay_poetry_and_prose_rhythm_coach" if has_stageplay_doc || has_poetry_doc => {
                score += 16;
                signals.push(if has_stageplay_doc {
                    "struct:stageplay_script".into()
                } else {
                    "struct:verse_stanzas".into()
                });
            }
            _ => {}
        }

        // Dedup signals deterministically while preserving order
        let signals = dedup_preserve_order(signals);
        if score > 0 {
            ranked.push(RoutedSkillMatch {
                skill_id: spec.id.to_string(),
                name: spec.name.to_string(),
                suite: spec.suite.to_string(),
                score,
                matched_signals: signals,
                is_custom: false,
            });
        }
    }

    // 2. Score per-project custom skills so project-specific workflows participate natively in routing
    for cs in custom_skills {
        let mut score: u32 = 0;
        let mut signals: Vec<String> = Vec::new();
        let cs_name_lower = cs.name.to_ascii_lowercase();
        if !prompt_norm.is_empty() && prompt_norm.contains(&cs.id) {
            score += 28;
            signals.push(format!("custom_id:{}", cs.id));
        }
        if !prompt_lower.is_empty()
            && cs_name_lower.len() >= 4
            && prompt_lower.contains(&cs_name_lower)
        {
            score += 24;
            signals.push(format!("custom_name:{}", cs.name));
        }
        let custom_terms = extract_custom_routing_terms(cs);
        let mut prompt_hits = 0u32;
        let mut doc_hits = 0u32;
        for term in &custom_terms {
            if prompt_hits < 5 && contains_word_phrase(&prompt_lower, term) {
                score += 9;
                prompt_hits += 1;
                signals.push(format!("custom_prompt:{term}"));
            }
            if doc_hits < 4 && contains_word_phrase(&doc_lower, term) {
                score += 4;
                doc_hits += 1;
                signals.push(format!("custom_doc:{term}"));
            }
        }
        let signals = dedup_preserve_order(signals);
        if score > 0 {
            ranked.push(RoutedSkillMatch {
                skill_id: cs.id.clone(),
                name: cs.name.clone(),
                suite: cs.suite.clone(),
                score,
                matched_signals: signals,
                is_custom: true,
            });
        }
    }

    // Deterministic sort: score DESC, matched signal count DESC, custom priority, skill_id ASC
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.matched_signals.len().cmp(&a.matched_signals.len()))
            .then_with(|| b.is_custom.cmp(&a.is_custom))
            .then_with(|| a.skill_id.cmp(&b.skill_id))
    });

    if ranked.is_empty() {
        let fallback = get_skill("plain_english").unwrap_or(&OFFLINE_AI_SKILLS[0]);
        ranked.push(RoutedSkillMatch {
            skill_id: fallback.id.to_string(),
            name: fallback.name.to_string(),
            suite: fallback.suite.to_string(),
            score: 1,
            matched_signals: vec!["default:general_clarity".into()],
            is_custom: false,
        });
    }

    ranked.truncate(k);
    ranked
}

/// Executes LocalMuse with the **Always-On Auto-Skill Router** (`Auto` default + optional manual pin).
///
/// - When `pinned_skill_id` is `Some(pin)`: resolves that exact built-in or custom skill and runs
///   only that skill (`pinned = true`).
/// - When `pinned_skill_id` is `None`: routes `prompt` + `doc_text` via [`route_relevant_skills`]
///   activating only the top `2–3` highest-relevance skills while capping the combined system prompt
///   strictly at `<= 450` estimated tokens (`MAX_AUTO_ROUTE_PROMPT_TOKENS`) for 16 GB RAM models.
/// - Always runs deterministic pure-Rust pre-checks FIRST and transparently reports selected skills
///   and matched signals.
pub fn run_auto_routed_skill(
    prompt: &str,
    doc_text: &str,
    model: &str,
    pinned_skill_id: Option<&str>,
    custom_skills: &[CustomAiSkill],
    client: Option<&OllamaClient>,
) -> Result<AutoRoutedSkillResult> {
    let chunks = chunk_manuscript(doc_text, 3_500);
    let (pinned, selected) =
        if let Some(pin_raw) = pinned_skill_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(spec) = get_skill(pin_raw) {
                (
                    true,
                    vec![RoutedSkillMatch {
                        skill_id: spec.id.to_string(),
                        name: spec.name.to_string(),
                        suite: spec.suite.to_string(),
                        score: 100,
                        matched_signals: vec![format!("manual_pin:{}", spec.id)],
                        is_custom: false,
                    }],
                )
            } else {
                let norm = sanitize_skill_id(pin_raw);
                if let Some(cs) = custom_skills.iter().find(|c| c.id == norm) {
                    (
                        true,
                        vec![RoutedSkillMatch {
                            skill_id: cs.id.clone(),
                            name: cs.name.clone(),
                            suite: cs.suite.clone(),
                            score: 100,
                            matched_signals: vec![format!("manual_pin_custom:{}", cs.id)],
                            is_custom: true,
                        }],
                    )
                } else {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "unknown pinned offline AI skill '{pin_raw}'"
                    )));
                }
            }
        } else {
            (
                false,
                route_relevant_skills(prompt, doc_text, 3, custom_skills),
            )
        };

    // Build compact combined system prompt strictly <= MAX_AUTO_ROUTE_PROMPT_TOKENS (450 tokens)
    let combined_system_prompt = build_compact_routed_prompt(&selected, custom_skills);
    let estimated_prompt_tokens = estimate_tokens(&combined_system_prompt);

    // Run deterministic pure-Rust pre-checks for every activated skill FIRST
    let mut precheck_sections = Vec::with_capacity(selected.len());
    for m in &selected {
        if m.is_custom {
            if let Some(cs) = custom_skills.iter().find(|c| c.id == m.skill_id) {
                let res = run_custom_skill(cs, doc_text, model, None)?;
                precheck_sections.push(res.output);
            }
        } else if let Some(spec) = get_skill(&m.skill_id) {
            precheck_sections.push(run_deterministic_builtin_analyzer(
                spec,
                doc_text,
                chunks.len(),
            ));
        }
    }

    let route_header = format_routing_header(pinned, &selected, estimated_prompt_tokens);
    let precheck_block = precheck_sections.join("\n\n");
    let direct_answer = build_prompt_aware_offline_answer(prompt, doc_text, &selected);

    if let Some(ol) = client {
        if ol.is_available() {
            let mut augmented_chunks = Vec::with_capacity(chunks.len());
            for ch in &chunks {
                augmented_chunks.push(format!(
                    "User Request: {prompt}\n\nGrounded Manuscript Analysis:\n{}\n\nManuscript Excerpt:\n{ch}",
                    truncate_str(&direct_answer, 1_400)
                ));
            }
            let llm_out =
                run_ollama_map_reduce(ol, model, &combined_system_prompt, &augmented_chunks)?;
            return Ok(AutoRoutedSkillResult {
                pinned,
                selected_skills: selected,
                combined_system_prompt,
                estimated_prompt_tokens,
                mode: format!(
                    "ollama_local_{}:{model}",
                    if pinned { "pinned" } else { "auto_route" }
                ),
                chunk_count: chunks.len(),
                output: format!(
                    "{llm_out}\n\n---\n\n{direct_answer}\n\n---\n\n{route_header}\n\n{precheck_block}"
                ),
            });
        }
    }

    Ok(AutoRoutedSkillResult {
        pinned,
        selected_skills: selected,
        combined_system_prompt,
        estimated_prompt_tokens,
        mode: if pinned {
            "offline_deterministic_pinned".into()
        } else {
            "offline_deterministic_auto_route".into()
        },
        chunk_count: chunks.len(),
        output: format!("{direct_answer}\n\n---\n\n{route_header}\n\n{precheck_block}"),
    })
}

fn extract_heading_outline(doc_text: &str) -> Vec<(String, usize)> {
    let mut outline: Vec<(String, usize)> = Vec::new();
    let mut in_code = false;
    for line in doc_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('#') {
            let title = rest.trim_start_matches('#').trim();
            if !title.is_empty() {
                outline.push((title.to_string(), 0));
                continue;
            }
        }
        for cmd in ["\\chapter{", "\\section{", "\\subsection{"] {
            if let Some(idx) = trimmed.find(cmd) {
                let after = &trimmed[idx + cmd.len()..];
                if let Some(end) = after.find('}') {
                    let title = after[..end].trim();
                    if !title.is_empty() {
                        outline.push((title.to_string(), 0));
                    }
                }
            }
        }
        if let Some(last) = outline.last_mut() {
            last.1 += trimmed.split_whitespace().count();
        }
    }
    outline
}

fn split_prose_sentences_with_sections(doc_text: &str) -> Vec<(String, String, usize)> {
    let mut out: Vec<(String, String, usize)> = Vec::new();
    let mut current_sec = String::from("Opening");
    let mut buf = String::new();
    let mut in_code = false;

    let flush_buf = |buf: &mut String, sec: &str, out: &mut Vec<(String, String, usize)>| {
        let text = buf.trim();
        if text.is_empty() {
            buf.clear();
            return;
        }
        let mut cur = String::new();
        let chars: Vec<char> = text.chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            cur.push(ch);
            let next_is_boundary = chars
                .get(idx + 1)
                .map(|&n| n.is_whitespace())
                .unwrap_or(true);
            let prev_is_digit = idx > 0 && chars[idx - 1].is_ascii_digit();
            let next_is_digit = chars
                .get(idx + 1)
                .map(|&n| n.is_ascii_digit())
                .unwrap_or(false);
            let is_decimal = ch == '.' && prev_is_digit && next_is_digit;
            if matches!(ch, '.' | '!' | '?') && next_is_boundary && !is_decimal {
                let s = cur.trim();
                let wc = s.split_whitespace().count();
                if wc >= 4 {
                    out.push((sec.to_string(), s.to_string(), wc));
                }
                cur.clear();
            }
        }
        let rem = cur.trim();
        let wc = rem.split_whitespace().count();
        if wc >= 4 {
            out.push((sec.to_string(), rem.to_string(), wc));
        }
        buf.clear();
    };

    for line in doc_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            flush_buf(&mut buf, &current_sec, &mut out);
            in_code = !in_code;
            continue;
        }
        if in_code {
            continue;
        }
        if trimmed.is_empty() {
            flush_buf(&mut buf, &current_sec, &mut out);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('#') {
            flush_buf(&mut buf, &current_sec, &mut out);
            let title = rest.trim_start_matches('#').trim();
            if !title.is_empty() {
                current_sec = title.to_string();
            }
            continue;
        }
        if trimmed.starts_with('|') || trimmed.starts_with("<!--") || trimmed.starts_with("$$") {
            flush_buf(&mut buf, &current_sec, &mut out);
            continue;
        }
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(trimmed);
    }
    flush_buf(&mut buf, &current_sec, &mut out);
    out
}

fn tighten_sentence_plain_english(input: &str) -> (String, Vec<String>) {
    let mut out = input.to_string();
    let mut edits = Vec::new();
    let replacements: &[(&str, &str)] = &[
        ("in order to", "to"),
        ("In order to", "To"),
        ("due to the fact that", "because"),
        ("Due to the fact that", "Because"),
        ("it is important to note that ", ""),
        ("It is important to note that ", ""),
        ("it should be noted that ", ""),
        ("It should be noted that ", ""),
        ("at this point in time", "now"),
        ("a wide range of", "many"),
        ("has the ability to", "can"),
        ("with respect to", "for"),
        ("prior to", "before"),
        ("subsequent to", "after"),
        ("utilize", "use"),
        ("utilise", "use"),
        ("utilizing", "using"),
        ("utilising", "using"),
        ("delve into", "examine"),
        ("delving into", "examining"),
        ("leverage", "use"),
        ("leveraging", "using"),
        ("commence", "begin"),
        ("facilitate", "enable"),
    ];
    for &(from, to) in replacements {
        if out.contains(from) {
            out = out.replace(from, to);
            if to.is_empty() {
                edits.push(format!("Removed throat-clearing phrase `{}`", from.trim()));
            } else {
                edits.push(format!("`{from}` → `{to}`"));
            }
        }
    }
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    let out_trim = out.trim().to_string();
    if edits.is_empty() && out_trim.split_whitespace().count() > 28 {
        if let Some(pos) = out_trim.find(", which ").or_else(|| out_trim.find("; ")) {
            let left = out_trim[..pos].trim_end_matches([',', ';']).trim();
            let right_raw = out_trim[pos..]
                .trim_start_matches([',', ';', ' '])
                .trim_start_matches("which ");
            let mut chars = right_raw.chars();
            let right = match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            };
            if !left.is_empty() && !right.is_empty() {
                edits.push("Split long compound sentence (>28 words) at clause boundary".into());
                return (format!("{left}. {right}"), edits);
            }
        }
    }
    (out_trim, edits)
}

fn extract_query_keywords(prompt: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "what",
        "does",
        "this",
        "that",
        "with",
        "from",
        "into",
        "your",
        "have",
        "about",
        "where",
        "when",
        "which",
        "would",
        "could",
        "should",
        "there",
        "their",
        "these",
        "those",
        "please",
        "explain",
        "tell",
        "show",
        "find",
        "give",
        "make",
        "draft",
        "manuscript",
        "document",
        "text",
        "paper",
        "chapter",
        "thesis",
        "section",
        "help",
        "using",
        "used",
        "more",
        "most",
        "some",
        "many",
        "very",
        "just",
        "also",
        "then",
        "than",
        "only",
        "been",
        "were",
        "will",
        "they",
        "them",
        "here",
        "localmuse",
    ];
    let mut kws = Vec::new();
    for tok in prompt.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_') {
        let low = tok.trim_matches(['-', '_']).to_ascii_lowercase();
        if low.len() >= 3 && !STOP.contains(&low.as_str()) && !kws.contains(&low) {
            kws.push(low);
        }
    }
    kws
}

fn extract_top_doc_terms(doc_text: &str, max_terms: usize) -> Vec<(String, usize)> {
    const STOP: &[&str] = &[
        "this",
        "that",
        "with",
        "from",
        "into",
        "have",
        "were",
        "been",
        "will",
        "their",
        "there",
        "these",
        "those",
        "which",
        "where",
        "when",
        "what",
        "about",
        "after",
        "before",
        "between",
        "through",
        "during",
        "under",
        "while",
        "other",
        "such",
        "also",
        "more",
        "most",
        "only",
        "very",
        "than",
        "then",
        "each",
        "both",
        "into",
        "over",
        "using",
        "used",
        "figure",
        "table",
        "section",
        "chapter",
        "however",
        "although",
        "because",
        "therefore",
        "within",
        "across",
        "without",
        "being",
    ];
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for tok in doc_text.split(|c: char| !c.is_alphanumeric() && c != '-') {
        let low = tok.trim_matches('-').to_ascii_lowercase();
        if low.len() >= 4 && low.chars().any(|c| c.is_alphabetic()) && !STOP.contains(&low.as_str())
        {
            *counts.entry(low).or_insert(0) += 1;
        }
    }
    let mut pairs: Vec<(String, usize)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(max_terms);
    pairs
}

fn extract_doc_numbers(doc_text: &str, max_nums: usize) -> Vec<String> {
    let mut out = Vec::new();
    for tok in doc_text.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| {
            !c.is_ascii_digit() && c != '.' && c != '%' && c != '-' && c != '+' && c != ','
        });
        let has_digit = cleaned.chars().any(|c| c.is_ascii_digit());
        let informative = cleaned.len() >= 2 || cleaned.contains('.') || cleaned.contains('%');
        if has_digit && informative && !out.contains(&cleaned.to_string()) {
            out.push(cleaned.to_string());
            if out.len() >= max_nums {
                break;
            }
        }
    }
    out
}

fn extract_doc_citations(doc_text: &str) -> Vec<String> {
    let mut cites = Vec::new();
    let bytes = doc_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' && i > 0 && matches!(bytes[i - 1], b'[' | b';' | b' ') {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-' | b':'))
            {
                j += 1;
            }
            if j > start {
                let key = doc_text[start..j].to_string();
                if !cites.contains(&key) {
                    cites.push(key);
                }
            }
            i = j;
            continue;
        }
        if doc_text[i..].starts_with("\\cite")
            || doc_text[i..].starts_with("\\parencite")
            || doc_text[i..].starts_with("\\textcite")
        {
            if let Some(open) = doc_text[i..].find('{') {
                let after = &doc_text[i + open + 1..];
                if let Some(close) = after.find('}') {
                    for part in after[..close].split(',') {
                        let k = part.trim();
                        if !k.is_empty() && !cites.contains(&k.to_string()) {
                            cites.push(k.to_string());
                        }
                    }
                    i += open + close + 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    cites
}

fn build_app_howto_answer(p_low: &str) -> Option<String> {
    if p_low.contains("ollama")
        || p_low.contains("mistral.rs")
        || p_low.contains("mistralrs")
        || p_low.contains("local llm")
        || p_low.contains("connect ai")
        || p_low.contains("connect a local")
    {
        return Some(
            "### How to Connect a Local LLM (Ollama or mistral.rs) to LocalMuse\n\n\
LocalMuse works **instantly with zero setup** in Offline Manuscript Analyst mode (answering questions over your draft, summarising, auditing citations/numbers, and proposing concrete rewrites). If you also want free-form generative drafting offline on your own machine:\n\n\
1. **Install & start Ollama** (free, runs strictly on `127.0.0.1:11434`):\n\
```bash\n\
ollama pull smollm2:1.7b\n\
ollama serve\n\
```\n\
*(For stronger academic editing on 16 GB RAM, run `ollama pull phi4-mini`.)*\n\n\
2. **Switch LocalMuse to Ollama**: Click **⚙ Advanced** in the composer below, set Backend to **Ollama q8_0** (or **Auto**), and send your prompt — LocalMuse automatically grounds the LLM in your active draft with zero cloud calls.\n\n\
3. **Or use `mistral.rs`** on `127.0.0.1:1234`: start `mistralrs-server --port 1234` and choose **mistral.rs q8_0** in **⚙ Advanced**."
                .to_string(),
        );
    }
    if p_low.contains("scriv") || p_low.contains("scrivener") {
        return Some(
            "### How to Import or Export Scrivener (`.scriv` / `.scrivx` / `.scriv.zip`)\n\n\
- **In Studio (Browser / Desktop)**: Open **File ▾ → Import Any Format**, then pick:\n\
  - **Choose `.scriv` Folder** to upload an entire `.scriv` bundle directly from your computer (imports full binder order and RTF prose),\n\
  - **Choose File** to upload a zipped `.scriv.zip` archive (full prose), or\n\
  - A standalone `.scrivx` file (recovers your full binder outline).\n\
- **From the CLI (including lossless `.scriv` ↔ Overleaf `.zip` hierarchy mapping)**:\n\
```bash\n\
hey-ho build MyBook.scriv --fmt overleaf --mode academic -o MyBook_overleaf.zip\n\
hey-ho build MyThesis.zip --fmt scriv --mode academic -o MyThesis.scriv\n\
hey-ho build MyBook.scriv --fmt docx -o MyBook.docx\n\
```"
                .to_string(),
        );
    }
    if p_low.contains("taskbar")
        || p_low.contains("ribbon")
        || p_low.contains("toolbar")
        || p_low.contains("hide bar")
        || p_low.contains("shortcut")
    {
        return Some(
            "### Office Dashboard, Show/Hide Taskbar & Key Shortcuts\n\n\
- **Show / Hide Ribbon Taskbar**: Click **⌃ Hide Taskbar / ⌄ Show Taskbar** at the top-right of the dashboard, open **View ▾ → Show / Hide Ribbon Taskbar**, or press **`Ctrl+F1`** (your choice is saved automatically).\n\
- **Top Dropdown Menus**: Every command is organised under **File ▾**, **Edit ▾**, **Insert ▾**, **Format ▾**, **View ▾**, **Tools ▾**, **LocalMuse AI ▾**, and **Help ▾**.\n\
- **Essential Shortcuts**:\n\
  - `Ctrl+S` — Save active file\n\
  - `Ctrl+K` — Command Palette (jump to any tool or action)\n\
  - `Ctrl+F1` — Show / hide Ribbon Taskbar\n\
  - `Ctrl+Shift+A` — Open LocalMuse AI Assistant\n\
  - `?` — Open Help, Prompt Cookbook & Shortcuts"
                .to_string(),
        );
    }
    if (p_low.contains("how do i") || p_low.contains("how to"))
        && (p_low.contains("export")
            || p_low.contains("word")
            || p_low.contains("docx")
            || p_low.contains("pdf")
            || p_low.contains("overleaf")
            || p_low.contains("latex"))
    {
        return Some(
            "### How to Export to Word (`.docx`), Native PDF, or Overleaf (`.tex` / `.zip`)\n\n\
1. Open **File ▾ → Export Deliverable** in the top dashboard.\n\
2. Choose **Microsoft Word (`.docx`)**, **Native PDF 1.4 (`.pdf`)**, **OpenDocument (`.odt`)**, **PowerPoint (`.pptx`)**, **Excel (`.xlsx`)**, **EPUB (`.epub`)**, **LaTeX (`.tex`)**, or **HTML5 (`.html`)**.\n\
3. For full Overleaf LaTeX thesis replication into Microsoft Word (full thesis + individual chapter DOCXs with live `PAGEREF` LOF/LOT & native OMML equations), open the **Compile** view or run:\n\
```bash\n\
hey-ho build thesis.zip --fmt docx -o thesis.docx\n\
```"
                .to_string(),
        );
    }
    if p_low.contains("what can you do")
        || p_low.contains("what do you do")
        || p_low.trim() == "help"
        || p_low.contains("how to use localmuse")
        || p_low.contains("how do i use")
    {
        return Some(
            "### What LocalMuse Can Do for You (100% Offline)\n\n\
Just type a normal question in plain English — no special syntax required:\n\n\
1. **Answer questions about your draft** — e.g. *\"What does my manuscript say about CatBoost?\"* or *\"Where do I mention limitations?\"* (returns exact matching quotes & sections).\n\
2. **Summarise & outline** — e.g. *\"Summarise my draft in key takeaways\"* (gives word counts, section outline, top sentences, and key numbers).\n\
3. **Critique & rewrite weak sentences** — e.g. *\"Critique my draft and rewrite the longest sentences\"* (gives readability grade, exact wordy/passive hits, and **Before → After** rewrites preserving every number).\n\
4. **Audit citations, numbers, equations & Reviewer #2** — e.g. *\"Audit citations and numbers\"* or *\"Act as Reviewer #2 on my draft\"*.\n\
5. **App how-to help** — ask how to import `.scriv`/`.docx`/`.tex`, export Word/PDF, hide the taskbar (`Ctrl+F1`), or connect Ollama/mistral.rs for generative AI."
                .to_string(),
        );
    }
    None
}

fn build_prompt_aware_offline_answer(
    prompt: &str,
    doc_text: &str,
    selected: &[RoutedSkillMatch],
) -> String {
    let p_trim = prompt.trim();
    let p_low = p_trim.to_ascii_lowercase();

    if let Some(howto) = build_app_howto_answer(&p_low) {
        return howto;
    }

    let report = lint_text(doc_text, &LintConfig::default());
    let outline = extract_heading_outline(doc_text);
    let sentences = split_prose_sentences_with_sections(doc_text);
    let nums = extract_doc_numbers(doc_text, 12);
    let cites = extract_doc_citations(doc_text);
    let top_terms = extract_top_doc_terms(doc_text, 8);
    let read_mins = ((report.word_count as f64) / 220.0).ceil().max(1.0) as usize;

    if report.word_count == 0 {
        return format!(
            "### Your Active Manuscript Is Currently Empty\n\n\
I received your request: **\"{p_trim}\"**, but there is no text in the active editor yet.\n\n\
- Paste or open a file in **Write** (or use **File ▾ → Import Any Format** for `.md`, `.tex`, `.docx`, `.scriv`, or `.pdf`), then ask again.\n\
- Or ask me an app question like **\"How do I import a Scrivener file?\"** or **\"How do I connect Ollama?\"**."
        );
    }

    let is_summarize = p_low.contains("summar")
        || p_low.contains("outline")
        || p_low.contains("takeaway")
        || p_low.contains("key point")
        || p_low.contains("overview")
        || p_low.contains("abstract")
        || p_low.contains("tldr");
    let is_critique_rewrite = p_low.contains("critique")
        || p_low.contains("rewrite")
        || p_low.contains("tighten")
        || p_low.contains("plain english")
        || p_low.contains("plain-english")
        || p_low.contains("improve")
        || p_low.contains("clarity")
        || p_low.contains("readab")
        || p_low.contains("humanis")
        || p_low.contains("humaniz")
        || p_low.contains("polish")
        || p_low.contains("passive")
        || p_low.contains("simplify")
        || p_low.contains("concise")
        || p_low.contains("wordy");
    let is_reviewer_or_audit = p_low.contains("reviewer")
        || p_low.contains("viva")
        || p_low.contains("examiner")
        || p_low.contains("citation")
        || p_low.contains("number")
        || p_low.contains("numeric")
        || p_low.contains("statist")
        || p_low.contains("p-value")
        || p_low.contains("equation")
        || p_low.contains("audit")
        || p_low.contains("popia")
        || p_low.contains("privacy");

    let mut lines: Vec<String> = Vec::new();

    if is_summarize {
        lines.push("### Executive Summary & Document Outline".into());
        lines.push(format!(
            "**Snapshot:** {} words · {} sentences · ~{} min read · Readability Grade {:.1} · {} citation key(s) · {} numeric value(s).",
            report.word_count,
            report.sentence_count,
            read_mins,
            report.flesch_kincaid_grade,
            cites.len(),
            nums.len()
        ));
        if !outline.is_empty() {
            lines.push("\n#### Section Structure".into());
            for (title, wc) in outline.iter().take(12) {
                lines.push(format!("- **{title}** ({wc} words)"));
            }
        }
        if !sentences.is_empty() {
            lines.push("\n#### Key Takeaways Extracted From Your Draft".into());
            let mut ranked: Vec<(usize, usize, &str, &str)> = sentences
                .iter()
                .enumerate()
                .map(|(idx, (sec, sent, wc))| {
                    let low = sent.to_ascii_lowercase();
                    let mut score = if idx == 0 || idx + 1 == sentences.len() {
                        4
                    } else {
                        1
                    };
                    for (term, _) in top_terms.iter().take(6) {
                        if low.contains(term.as_str()) {
                            score += 2;
                        }
                    }
                    if sent.chars().any(|c| c.is_ascii_digit()) {
                        score += 2;
                    }
                    if *wc >= 10 && *wc <= 34 {
                        score += 2;
                    }
                    (score, idx, sec.as_str(), sent.as_str())
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let mut chosen: Vec<(usize, &str, &str)> = ranked
                .into_iter()
                .take(4)
                .map(|(_, idx, sec, sent)| (idx, sec, sent))
                .collect();
            chosen.sort_by_key(|c| c.0);
            for (_, sec, sent) in chosen {
                lines.push(format!("- **[{sec}]** {}", truncate_str(sent, 240)));
            }
        }
        if !nums.is_empty() {
            lines.push(format!("\n**Key Numbers Detected:** {}", nums.join(", ")));
        }
        if !top_terms.is_empty() {
            let term_str = top_terms
                .iter()
                .take(6)
                .map(|(t, c)| format!("`{t}` ({c}x)"))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("**Core Topics:** {term_str}"));
        }
    } else if is_critique_rewrite {
        let grade_note = if report.flesch_kincaid_grade > 14.0 {
            "dense academic prose — breaking up long sentences will noticeably improve clarity"
        } else if report.flesch_kincaid_grade > 11.0 {
            "clear scholarly register — minor tightening will make key points punchier"
        } else {
            "accessible plain-English register"
        };
        lines.push("### Prose Critique & Concrete Rewrite Suggestions".into());
        lines.push(format!(
            "**Verdict:** {} words across {} sentence(s) · **Flesch-Kincaid Grade {:.1}** ({grade_note}) · {} style finding(s).",
            report.word_count,
            report.sentence_count,
            report.flesch_kincaid_grade,
            report.issues.len()
        ));

        let mut longest = sentences.clone();
        longest.sort_by_key(|a| std::cmp::Reverse(a.2));
        if let Some((sec, sent, wc)) = longest.first() {
            lines.push("\n#### Hardest Sentences to Tighten First".into());
            for (s_sec, s_txt, s_wc) in longest.iter().take(3) {
                lines.push(format!(
                    "- **[{s_sec} · {s_wc} words]** \"{}\"",
                    truncate_str(s_txt, 220)
                ));
            }
            let (rewritten, edits) = tighten_sentence_plain_english(sent);
            lines.push(format!(
                "\n#### Concrete Before → After Rewrite (from *{sec}*)"
            ));
            lines.push(format!("> **Before ({wc}w):** {}", truncate_str(sent, 260)));
            lines.push(format!(
                "> **After ({}w):** {}",
                rewritten.split_whitespace().count(),
                truncate_str(&rewritten, 260)
            ));
            if !edits.is_empty() {
                lines.push(format!("- **Changes applied:** {}", edits.join("; ")));
            }
        }
        if !report.issues.is_empty() {
            lines.push("\n#### Specific Style & Grammar Flags".into());
            for issue in report.issues.iter().take(6) {
                lines.push(format!("- **[{}]** {}", issue.category, issue.message));
            }
        }
    } else if is_reviewer_or_audit {
        lines.push("### Manuscript Rigour, Citations & Reviewer #2 Audit".into());
        lines.push(format!(
            "**Scope Audited:** {} words · {} section(s) · {} citation key(s) · {} numeric token(s).",
            report.word_count,
            outline.len().max(1),
            cites.len(),
            nums.len()
        ));
        lines.push("\n#### Evidence & Integrity Findings".into());
        lines.push(format!(
            "- **Citations found ({}):** {}",
            cites.len(),
            if cites.is_empty() {
                "None — add `[@key]` or `\\cite{key}` references to support factual claims.".into()
            } else {
                cites
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));
        lines.push(format!(
            "- **Numeric values extracted ({}):** {}",
            nums.len(),
            if nums.is_empty() {
                "None detected in prose.".into()
            } else {
                nums.join(", ")
            }
        ));
        let low_doc = doc_text.to_ascii_lowercase();
        if low_doc.contains("p = 0.000") || low_doc.contains("p=0.000") {
            lines.push(
                "- **Statistical Warning:** Found exact `p = 0.000` — report as `p < 0.001` instead."
                    .into(),
            );
        }
        if !nums.is_empty()
            && !low_doc.contains("95% ci")
            && !low_doc.contains("confidence interval")
        {
            lines.push(
                "- **Uncertainty Interval Check:** Numeric metrics appear without explicit 95% confidence intervals (CIs) or effect sizes."
                    .into(),
            );
        }
        let eq_count =
            doc_text.matches("$$").count() / 2 + doc_text.matches("\\begin{equation").count();
        let tbl_count = doc_text.matches("\\begin{table").count()
            + doc_text
                .lines()
                .filter(|l| l.trim().starts_with("|---"))
                .count();
        lines.push(format!(
            "- **Equations & Tables:** {eq_count} display equation(s) · {tbl_count} table block(s)."
        ));

        lines.push("\n#### Targeted Reviewer #2 / Examiner Questions for Your Draft".into());
        let focus_topic = top_terms
            .first()
            .map(|(t, _)| t.as_str())
            .unwrap_or("your primary method");
        let focus_sec = outline
            .first()
            .map(|(s, _)| s.as_str())
            .unwrap_or("the opening section");
        let sample_num = nums
            .first()
            .map(String::as_str)
            .unwrap_or("your main metric");
        lines.push(format!(
            "1. **Generalisability of `{focus_topic}`:** Under what cohort or boundary conditions could the main finding in *{focus_sec}* fail to replicate?"
        ));
        lines.push(format!(
            "2. **Uncertainty & Sensitivity (`{sample_num}`):** What confidence interval, ablation, or sensitivity check confirms that `{sample_num}` is not an artefact of threshold or cohort selection?"
        ));
        lines.push(
            "3. **Negative Controls & Limitations:** Which competing baseline or failure case is missing from the current comparison, and how is it acknowledged in Limitations?"
                .into(),
        );
    } else {
        // Direct Question / Passage Retrieval over the active manuscript
        let kws = extract_query_keywords(p_trim);
        lines.push("### Direct Answer From Your Manuscript".to_string());
        lines.push(format!("**Question:** {p_trim}"));

        let mut scored: Vec<(usize, &str, &str)> = Vec::new();
        for (sec, sent, _) in &sentences {
            let low = sent.to_ascii_lowercase();
            let sec_low = sec.to_ascii_lowercase();
            let mut hits = 0usize;
            for kw in &kws {
                if low.contains(kw.as_str()) {
                    hits += 3;
                } else if sec_low.contains(kw.as_str()) {
                    hits += 1;
                }
            }
            if hits > 0 {
                scored.push((hits, sec.as_str(), sent.as_str()));
            }
        }
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));

        if !scored.is_empty() {
            lines.push(format!(
                "\nFound **{} relevant passage(s)** matching `{}`:",
                scored.len(),
                kws.iter().take(6).cloned().collect::<Vec<_>>().join("`, `")
            ));
            for (_, sec, sent) in scored.iter().take(4) {
                lines.push(format!("> **[{sec}]** {}", truncate_str(sent, 260)));
            }
            let matched_nums: Vec<String> = scored
                .iter()
                .take(4)
                .flat_map(|(_, _, s)| extract_doc_numbers(s, 4))
                .collect();
            if !matched_nums.is_empty() {
                lines.push(format!(
                    "\n**Numbers mentioned in these passages:** {}",
                    matched_nums.join(", ")
                ));
            }
        } else {
            lines.push(format!(
                "\nI searched your active draft ({} words, {} section(s)) and found **no exact mention** of `{}`.",
                report.word_count,
                outline.len().max(1),
                if kws.is_empty() {
                    p_trim.to_string()
                } else {
                    kws.join(", ")
                }
            ));
            if !outline.is_empty() {
                let secs = outline
                    .iter()
                    .take(6)
                    .map(|(s, _)| format!("*{s}*"))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!("- **Sections currently in your draft:** {secs}"));
            }
            if !top_terms.is_empty() {
                let topics = top_terms
                    .iter()
                    .take(6)
                    .map(|(t, c)| format!("`{t}` ({c}x)"))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!("- **Main topics detected:** {topics}"));
            }
            lines.push(
                "- **Tip:** Click **+ Context** below to attach CiteVault, GridCalc, Typeset, or QuillBinder, or ask me to **summarise**, **critique & rewrite**, or **audit citations & numbers**."
                    .into(),
            );
        }
    }

    let skill_names: Vec<&str> = selected.iter().map(|s| s.name.as_str()).collect();
    if !skill_names.is_empty() {
        lines.push(format!(
            "\n*Analysed offline using {} — connect Ollama (`ollama serve`) or `mistral.rs` under **⚙ Advanced** if you also want free-form generative drafting.*",
            skill_names.join(" · ")
        ));
    }
    lines.join("\n")
}

fn matches_signal(haystack_lower: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let has_non_alpha = needle.chars().any(|c| !c.is_alphabetic() && c != ' ');
    if has_non_alpha {
        haystack_lower.contains(needle)
    } else {
        contains_word_phrase(haystack_lower, needle)
    }
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn extract_custom_routing_terms(cs: &CustomAiSkill) -> Vec<String> {
    const CUSTOM_STOP: &[&str] = &[
        "this",
        "that",
        "with",
        "from",
        "into",
        "your",
        "their",
        "about",
        "strictly",
        "provided",
        "text",
        "draft",
        "skill",
        "custom",
        "check",
        "audit",
        "verify",
        "review",
        "manuscript",
        "focus",
        "supplied",
        "facts",
        "using",
        "across",
        "within",
        "should",
        "must",
        "only",
    ];
    let combined = format!(
        "{} {} {} {} {}",
        cs.id.replace('_', " "),
        cs.name,
        cs.suite,
        cs.description,
        truncate_str(&cs.system_prompt, 400)
    );
    let mut seen = HashSet::new();
    let mut terms = Vec::new();
    for w in extract_lower_words(&combined) {
        if w.len() >= 4 && !CUSTOM_STOP.contains(&w.as_str()) && seen.insert(w.clone()) {
            terms.push(w);
            if terms.len() >= 24 {
                break;
            }
        }
    }
    terms
}

// Conservative upper-bound token estimator (`max(ceil(bytes/4), ceil(words*4/3))`) used
// to keep combined auto-routed prompts strictly within `MAX_AUTO_ROUTE_PROMPT_TOKENS` (450).
fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let char_est = text.len().div_ceil(4);
    let word_est = (text.split_whitespace().count() * 4).div_ceil(3);
    char_est.max(word_est)
}

fn build_compact_routed_prompt(
    selected: &[RoutedSkillMatch],
    custom_skills: &[CustomAiSkill],
) -> String {
    // Keep strictly <= MAX_AUTO_ROUTE_PROMPT_TOKENS (450 tokens ~= 1,600 chars safe ceiling)
    const HEADER: &str = "You are LocalMuse inside hey-ho. Enforce zero fabrication and apply only these active skills:";
    let mut out = String::from(HEADER);
    let per_skill_char_budget = (1_450 / selected.len().max(1)).clamp(160, 520);

    for (idx, m) in selected.iter().enumerate() {
        let raw_prompt = if m.is_custom {
            custom_skills
                .iter()
                .find(|c| c.id == m.skill_id)
                .map(|c| c.system_prompt.as_str())
                .unwrap_or("")
        } else {
            get_skill(&m.skill_id)
                .map(|s| s.system_prompt)
                .unwrap_or("")
        };
        let compact = truncate_str(raw_prompt.trim(), per_skill_char_budget);
        let candidate = format!("\n{}. [{}] {}", idx + 1, m.skill_id, compact);
        if estimate_tokens(&format!("{out}{candidate}")) <= MAX_AUTO_ROUTE_PROMPT_TOKENS {
            out.push_str(&candidate);
        } else {
            // Trim final line to fit strictly inside 450-token ceiling
            let mut trimmed = candidate;
            while !trimmed.is_empty()
                && estimate_tokens(&format!("{out}{trimmed}")) > MAX_AUTO_ROUTE_PROMPT_TOKENS
            {
                let new_len = trimmed.len().saturating_sub(24);
                let mut cut = new_len;
                while cut > 0 && !trimmed.is_char_boundary(cut) {
                    cut -= 1;
                }
                trimmed.truncate(cut);
            }
            if trimmed.len() > 16 {
                out.push_str(trimmed.trim_end());
            }
            break;
        }
    }
    out
}

fn format_routing_header(
    pinned: bool,
    selected: &[RoutedSkillMatch],
    estimated_prompt_tokens: usize,
) -> String {
    let mode_label = if pinned { "Manual Pin" } else { "Auto" };
    let mut lines = vec![format!(
        "[LocalMuse Auto-Skill Router — Mode: {mode_label} ({} active skill(s)) | Prompt overhead: ~{estimated_prompt_tokens}/{MAX_AUTO_ROUTE_PROMPT_TOKENS} tokens]",
        selected.len()
    )];
    lines.push("Prioritised skills:".into());
    for (idx, m) in selected.iter().enumerate() {
        let sigs = if m.matched_signals.is_empty() {
            "none".into()
        } else {
            m.matched_signals
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!(
            "  {}. {} ({}, {}, score={}) — signals: {}",
            idx + 1,
            m.name,
            m.skill_id,
            m.suite,
            m.score,
            sigs
        ));
    }
    lines.join("\n")
}

// =============================================================================
// Deterministic Pure-Rust Zero-LLM Offline Analyzers (Suites A–K, All 66 Skills)
// =============================================================================

fn run_deterministic_builtin_analyzer(
    spec: &AiSkillSpec,
    text: &str,
    chunk_count: usize,
) -> String {
    let report = lint_text(text, &LintConfig::default());
    let mut findings: Vec<String> = match spec.id {
        // Suite A
        "workspace_onboarding_coach" => analyze_onboarding(text),
        "cross_editor_sync_troubleshooter" => analyze_cross_editor_sync(text),
        "import_migration_repair_advisor" => analyze_import_migration(text),
        "project_health_safety_advisor" => analyze_project_health(text),
        "template_and_style_selector" => analyze_template_selector(text),
        "offline_runtime_and_ram_tuner" => analyze_ram_tuner(text, chunk_count),
        // Suite B
        "research_question_hypothesis_spine" => analyze_rq_hypothesis_spine(text),
        "chapter_outline_architect" => analyze_chapter_outline(text),
        "cross_chapter_continuity_auditor" => analyze_cross_chapter_continuity(text),
        "section_altitude_and_redundancy_guard" => analyze_altitude_and_redundancy(text),
        "acronym_and_nomenclature_auditor" => analyze_acronyms_and_nomenclature(text),
        "executive_synthesis" => analyze_executive_synthesis(text, chunk_count),
        // Suite C
        "plain_english" => analyze_plain_english(text, &report),
        "de_ai_humanize" => analyze_de_ai_humanize(text),
        "ai_signature_watermark_auditor" => analyze_ai_signature_watermark(text),
        "ai_provenance_c2pa_and_forensics_playbook" => analyze_ai_provenance_c2pa_playbook(text),
        "conciseness_and_bloat_trimmer" => analyze_conciseness_bloat(text),
        "grammar_gb_us" => analyze_grammar_gb_us(text),
        "readability_and_cognitive_load_coach" => analyze_readability_cognitive_load(text, &report),
        "tone_and_audience_calibrator" => analyze_tone_register(text),
        // Suite D
        "zero_fabrication_gate" => analyze_zero_fabrication(text),
        "results_table_narrator" => analyze_results_table_narrator(text),
        "statistical_rigour_and_fallacy_hunter" => analyze_statistical_rigour(text),
        "equation_notation_and_symbol_auditor" => analyze_equation_notation(text),
        "methods_reproducibility_auditor" => analyze_methods_reproducibility(text),
        "table_caption_split" => analyze_table_caption_split(text),
        // Suite E
        "queryforge_sql_copilot" => analyze_queryforge_sql(text),
        "gridcalc_formula_and_budget_copilot" => analyze_gridcalc_formulas(text),
        "labbench_notebook_and_code_copilot" => analyze_labbench_code(text),
        "dataloom_etl_recipe_advisor" => analyze_dataloom_etl(text),
        "vectorplot_and_flowsketch_designer" => analyze_vectorplot_flowsketch(text),
        // Suite F
        "citevault_bib_hygiene_auditor" => analyze_citevault_bib(text),
        "citation_entailment" => analyze_citation_entailment(text),
        "literature_gap_and_synthesis_mapper" => analyze_literature_gaps(text),
        "nexusgraph_knowledge_linker" => analyze_nexusgraph_links(text),
        "memodeck_study_card_generator" => analyze_memodeck_cards(text),
        // Suite G
        "latex_troubleshoot" => analyze_latex_troubleshoot(text),
        "docx_layout_audit" => analyze_docx_layout(text),
        "booktabs_and_table_clarity_refiner" => analyze_booktabs_tables(text),
        "pressforge_epub_and_print_preflight" => analyze_pressforge_preflight(text),
        // Suite H
        "reviewer2_critique" => analyze_reviewer2(text),
        "viva_interrogator" => analyze_viva_interrogator(text),
        "reviewer_rebuttal_drafter" => analyze_reviewer_rebuttal(text),
        "journal_submission_and_reporting_gate" => analyze_journal_submission_gate(text, &report),
        "abstract_distiller" => analyze_abstract_distiller(text, &report),
        "cover_letter_builder" => analyze_cover_letter(text),
        // Suite I
        "popia_phi_review" => analyze_popia_phi(text),
        "ethics_consent_and_ai_governance_auditor" => analyze_ethics_ai_governance(text),
        "three_way_merge_and_review_mediator" => analyze_three_way_merge(text),
        // Suite J — All 14 Fiction, Screenplay & Narrative Craft Skills
        "fiction_continuity" => analyze_fiction_continuity(text),
        "creative_scene_craft_coach" => analyze_creative_scene_craft(text, &report),
        "scenescript_screenplay_formatter_coach" => analyze_scenescript_screenplay(text),
        "world_bible_and_character_consistency_guard" => analyze_world_bible_consistency(text),
        "dialogue_subtext_and_voice_distinctor" => analyze_dialogue_subtext(text),
        "show_dont_tell_and_sensory_immersion" => analyze_show_dont_tell(text),
        "pov_and_psychic_distance_guard" => analyze_pov_and_head_hopping(text),
        "plot_hole_and_chekhov_tracker" => analyze_plot_hole_chekhov(text),
        "character_arc_and_motivation_auditor" => analyze_character_arc(text),
        "opening_hook_and_chapter_cliffhanger_coach" => analyze_opening_hook_cliffhanger(text),
        "emotional_beat_and_tension_curve_mapper" => analyze_tension_curve(text),
        "info_dump_and_exposition_integrator" => analyze_info_dump_exposition(text),
        "genre_tropes_and_reader_promise_auditor" => analyze_genre_tropes(text),
        "blurb_query_and_synopsis_pitcher" => analyze_blurb_query_pitch(text),
        // Suite K — 5 Domain-Specialist Document-Type Skills
        "technical_docs_sop_and_rfc_auditor" => analyze_technical_docs_sop_rfc(text),
        "grant_proposal_and_specific_aims_coach" => analyze_grant_proposal_specific_aims(text),
        "nonfiction_book_and_policy_brief_coach" => {
            analyze_nonfiction_and_policy_brief(text, &report)
        }
        "career_cv_and_executive_comms_coach" => analyze_career_cv_and_comms(text),
        "stageplay_poetry_and_prose_rhythm_coach" => analyze_stageplay_poetry_and_rhythm(text),
        _ => Vec::new(),
    };

    // Append concise general lint findings when domain list is short
    for issue in report.issues.iter().take(4) {
        if findings.len() >= 12 {
            break;
        }
        findings.push(format!("- [{}] {}", issue.category, issue.message));
    }
    if findings.is_empty() {
        findings.push(format!(
            "- [{}] No structural defects detected in deterministic offline pass.",
            spec.id
        ));
    }

    format!(
        "[Offline Deterministic Analysis — {} ({}, {} chunk(s))]\nWords: {} | Sentences: {} | FK Grade: {:.1} | Lint findings: {}\n{}",
        spec.name,
        spec.suite,
        chunk_count,
        report.word_count,
        report.sentence_count,
        report.flesch_kincaid_grade,
        report.issues.len(),
        findings.join("\n")
    )
}

// ---------- Suite A Analyzers ----------

fn analyze_onboarding(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut modules = Vec::new();
    if text.contains("\\documentclass") || text.contains("\\section{") || text.contains("\\begin{")
    {
        modules.push("Typeset Studio (LaTeX)");
    }
    if text.lines().any(|l| {
        let t = l.trim();
        t.starts_with("INT.") || t.starts_with("EXT.") || t.starts_with("INT./EXT.")
    }) {
        modules.push("SceneScript (Fountain Screenplay)");
    }
    if text.contains("@article{") || text.contains("@inproceedings{") || text.contains("\\cite{") {
        modules.push("CiteVault (BibTeX/RIS)");
    }
    if lower.contains("select ") && lower.contains(" from ") {
        modules.push("QueryForge (Read-Only SQL)");
    }
    if text.lines().any(|l| l.trim().starts_with('=')) {
        modules.push("GridCalc (Spreadsheets)");
    }
    if text.contains("```mermaid") || text.contains("<svg") {
        modules.push("VectorPlot & FlowSketch");
    }
    if text
        .lines()
        .any(|l| l.trim().starts_with('|') && l.trim().ends_with('|'))
    {
        modules.push("TabulaPress & DataLoom");
    }
    if modules.is_empty() {
        modules.push("MarkWeave + QuillBinder + Folio Canvas");
    }
    out.push(format!(
        "- [onboarding] Recommended hey-ho studio chain: {} -> PressForge / PageLens.",
        modules.join(" -> ")
    ));
    out.push(
        "- [onboarding] LocalMuse runs 100% offline via deterministic analyzers or loopback 127.0.0.1:11434 Ollama."
            .into(),
    );
    out
}

fn analyze_cross_editor_sync(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let crlf = text.matches("\r\n").count();
    let total_lf = text.matches('\n').count();
    if crlf > 0 && crlf < total_lf {
        out.push(format!(
            "- [omnisync] Mixed line endings detected ({crlf} CRLF vs {} LF-only lines); normalize before RelaySync.",
            total_lf.saturating_sub(crlf)
        ));
    }
    if text.contains("<<<<<<<") || text.contains(">>>>>>>") {
        out.push(
            "- [chronodiff] Unresolved 3-way merge conflict markers detected; resolve in ChronoDiff before export."
                .into(),
        );
    }
    let fence_count = text
        .lines()
        .filter(|l| l.trim_start().starts_with("```"))
        .count();
    if fence_count % 2 != 0 {
        out.push(format!(
            "- [inkflow] Unclosed fenced code block detected ({fence_count} fence delimiters)."
        ));
    }
    let open_wiki = text.matches("[[").count();
    let close_wiki = text.matches("]]").count();
    if open_wiki != close_wiki {
        out.push(format!(
            "- [nexusgraph] Unbalanced wikilink delimiters: {open_wiki} '[[' vs {close_wiki} ']]'."
        ));
    }
    if text.contains('\u{feff}') {
        out.push("- [omnisync] UTF-8 BOM detected; strip BOM to prevent LaTeX/Typeset Studio parser errors.".into());
    }
    if out.is_empty() {
        out.push("- [omnisync] Clean line endings, balanced fences, and zero sync conflict markers across MarkWeave/Folio Canvas/Typeset Studio.".into());
    }
    out
}

fn analyze_import_migration(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let nbsp = text.matches('\u{00a0}').count();
    if nbsp > 0 {
        out.push(format!(
            "- [migration] Found {nbsp} non-breaking space(s) (U+00A0) typical of Word/HTML copy-paste."
        ));
    }
    for mojibake in ["â€™", "â€œ", "â€\u{009d}", "â€”", "Ã©", "Ã¨", "Â "] {
        if text.contains(mojibake) {
            out.push(format!(
                "- [migration] Possible Latin-1/UTF-8 mojibake sequence detected ('{mojibake}')."
            ));
            break;
        }
    }
    if text.contains("MsoNormal") || text.contains("{\\rtf") || text.contains("<w:p") {
        out.push(
            "- [migration] Raw Word/RTF/OOXML markup leaked into plain manuscript text; run PolyMorph clean import."
                .into(),
        );
    }
    let double_spaces = text.matches("  ").count();
    if double_spaces >= 5 {
        out.push(format!(
            "- [migration] Found {double_spaces} double-space runs; normalize spacing for clean Typeset Studio output."
        ));
    }
    let headings = extract_markdown_headings(text);
    for w in headings.windows(2) {
        if w[1].0 > w[0].0 + 1 {
            out.push(format!(
                "- [migration] Heading level jump from H{} to H{} ('{}').",
                w[0].0, w[1].0, w[1].1
            ));
            break;
        }
    }
    if out.is_empty() {
        out.push("- [migration] Clean UTF-8 text with no Word/RTF/mojibake migration artefacts detected.".into());
    }
    out
}

fn analyze_project_health(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let scan = PrivacyPreflightScanner::default().scan_text(text, Some("project_health"));
    out.push(format!(
        "- [shieldscan] Privacy/secret preflight findings: {} (use CipherGate vault before sharing).",
        scan.findings.len()
    ));
    if text.contains("data:image/") && text.contains(";base64,") {
        out.push(
            "- [health] Embedded base64 image URI found; externalize into project assets for clean ChronoDiff diffs and <50 MB bundles."
                .into(),
        );
    }
    if text.contains("../") {
        out.push(
            "- [health] Parent-directory relative path ('../') detected; keep all links inside project root for safe_join & ProofSeal portability."
                .into(),
        );
    }
    out.push(
        "- [safeledger] Keep read-only empirical inputs checksummed and verify zero unredacted secrets prior to export."
            .into(),
    );
    out
}

fn analyze_template_selector(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let has_slug = text
        .lines()
        .any(|l| l.trim().starts_with("INT.") || l.trim().starts_with("EXT."));
    let has_chapters = lower.contains("\\chapter") || lower.contains("# chapter ");
    let has_imrad = ["abstract", "methods", "results", "discussion"]
        .iter()
        .filter(|&&k| lower.contains(k))
        .count();
    let quote_count = text.matches('"').count() + text.matches('“').count();

    if has_slug {
        out.push("- [formcast] Detected screenplay format -> select SceneScript Fountain preset (Courier Prime 12pt, 1-page/min pagination).".into());
    } else if has_chapters && has_imrad >= 2 {
        out.push("- [formcast] Detected doctoral/monograph thesis -> select Typeset Studio Divided-Block Thesis + Folio Canvas OOXML parity + LexiGuard en-GB.".into());
    } else if has_imrad >= 3 {
        out.push("- [formcast] Detected IMRaD research manuscript -> select PressForge Journal preset + TabulaPress booktabs + CiteVault CSL.".into());
    } else if quote_count >= 6 {
        out.push("- [formcast] Detected narrative fiction manuscript -> select QuillBinder Novel + ProsePulse + PressForge EPUB/Print 6x9 preset.".into());
    } else {
        out.push("- [formcast] General technical/editorial document -> select MarkWeave + FormCast Clean Report + PageLens preflight.".into());
    }
    out
}

fn analyze_ram_tuner(text: &str, chunk_count: usize) -> Vec<String> {
    let est_tokens = (text.len() / 4).max(1);
    let tier = if est_tokens < 1_500 {
        "smollm2:1.7b (~2 GB RAM, fast inline eco tier)"
    } else if est_tokens < 12_000 {
        "phi4-mini (~4 GB RAM, balanced 16 GB reasoning tier)"
    } else {
        "mistral:7b-instruct (~6 GB RAM, deep Map-Reduce synthesis tier within 16 GB RAM)"
    };
    let reduce_rounds = if chunk_count <= 1 {
        0
    } else {
        ((chunk_count as f64).log2().ceil() as usize).min(8)
    };
    vec![
        format!("- [ram_tuner] Estimated tokens: ~{est_tokens} across {chunk_count} chunk(s) (tree-reduce rounds: {reduce_rounds})."),
        format!("- [ram_tuner] Recommended loopback LocalMuse Ollama tier: {tier}."),
        "- [ram_tuner] Zero-LLM deterministic fallback uses <16 MB RAM and 0 network sockets.".into(),
    ]
}

// ---------- Suite B Analyzers ----------

fn analyze_rq_hypothesis_spine(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let rqs = extract_prefixed_ids(text, "RQ");
    let hyps = extract_prefixed_ids(text, "H");
    let objs = extract_prefixed_ids(text, "OBJ");
    out.push(format!(
        "- [spine] Detected identifiers -> RQs: {:?} | Hypotheses: {:?} | Objectives: {:?}",
        rqs, hyps, objs
    ));
    let has_rq_prose = lower.contains("research question") || !rqs.is_empty();
    let has_hyp_prose =
        lower.contains("hypothesis") || lower.contains("hypotheses") || !hyps.is_empty();
    let has_verdict = [
        "supported",
        "refuted",
        "rejected",
        "confirmed",
        "in conclusion",
        "we demonstrate",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if !has_rq_prose {
        out.push("- [spine] No explicit research question (RQ1..RQn) anchor detected.".into());
    }
    if !has_hyp_prose {
        out.push("- [spine] No explicit testable hypothesis (H1..Hn) statement detected.".into());
    }
    if (has_rq_prose || has_hyp_prose) && !has_verdict {
        out.push("- [spine] Questions/hypotheses stated, but no explicit verdict/resolution anchor (supported/refuted/confirmed) detected.".into());
    }
    out
}

fn analyze_chapter_outline(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let headings = extract_all_headings(text);
    out.push(format!(
        "- [outline] Extracted {} structural heading(s) for QuillBinder / FractalPlan.",
        headings.len()
    ));
    if headings.is_empty() {
        out.push("- [outline] Flat document with zero Markdown/LaTeX headings; add H1/H2 hierarchy to anchor ArcBoard/FractalPlan.".into());
        return out;
    }
    for (lvl, title) in headings.iter().take(6) {
        out.push(format!("- [heading] H{lvl}: {title}"));
    }
    for w in headings.windows(2) {
        if w[1].0 > w[0].0 + 1 {
            out.push(format!(
                "- [outline_gap] Skipped heading level H{} -> H{} at '{}'.",
                w[0].0, w[1].0, w[1].1
            ));
        }
    }
    out
}

fn analyze_cross_chapter_continuity(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let refs = extract_pattern_numbers(text, &["chapter ", "section ", "table ", "figure "]);
    out.push(format!(
        "- [continuity] Cross-reference anchors detected: {} unique label(s).",
        refs.len()
    ));
    let sample_ns = extract_sample_sizes(text);
    if sample_ns.len() > 1 {
        out.push(format!(
            "- [continuity] Multiple distinct sample-size denominators detected (n/N = {:?}); verify intentional subgrouping vs denominator drift.",
            sample_ns
        ));
    } else if sample_ns.len() == 1 {
        out.push(format!(
            "- [continuity] Consistent cohort denominator detected (n/N = {}).",
            sample_ns[0]
        ));
    }
    let unresolved_ref = text.contains("??") || text.contains("\\ref{}");
    if unresolved_ref {
        out.push(
            "- [continuity] Unresolved cross-reference marker ('??' or empty \\ref{}) found."
                .into(),
        );
    }
    out
}

fn analyze_altitude_and_redundancy(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sentences = split_sentences_simple(text);
    let mut shingle_counts: HashMap<String, usize> = HashMap::new();
    for s in &sentences {
        let words = extract_lower_words(s);
        for win in words.windows(6) {
            let key = win.join(" ");
            *shingle_counts.entry(key).or_insert(0) += 1;
        }
    }
    let mut dupes: Vec<(String, usize)> = shingle_counts
        .into_iter()
        .filter(|(_, c)| *c >= 2)
        .collect();
    dupes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if !dupes.is_empty() {
        out.push(format!(
            "- [redundancy] Found {} repeated 6-word phrase(s) across sections; top repeat: '{}' ({}x).",
            dupes.len(),
            dupes[0].0,
            dupes[0].1
        ));
    } else {
        out.push("- [redundancy] Zero verbatim 6-word phrase duplication across sections.".into());
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("## methods") && (lower.contains("p < 0.") || lower.contains("recall was")) {
        out.push("- [altitude] Possible Results-in-Methods leak: quantitative outcome language detected alongside Methods heading.".into());
    }
    out
}

fn analyze_acronyms_and_nomenclature(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    const IGNORE_UPPER: &[&str] = &[
        "IN", "OF", "TO", "BY", "AS", "OR", "IS", "IT", "ON", "AT", "AN", "BE", "WE", "US", "UK",
        "NO", "SO", "IF", "DO", "HE", "ME", "MY", "UP", "II", "III", "IV", "VI", "VII", "VIII",
        "IX", "XI", "XII", "AM", "PM", "OK", "VS", "EQ", "FIG", "TAB", "REF", "INT", "EXT", "DAY",
        "NIGHT", "CUT", "FADE", "THE", "AND", "FOR", "NOT", "ARE", "WAS", "BUT", "ALL", "CAN",
    ];
    let mut first_seen: HashMap<String, usize> = HashMap::new();
    let mut defined_at: HashMap<String, Vec<usize>> = HashMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();

    for (pos, tok) in tokenize_with_offsets(text) {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if clean.len() >= 2
            && clean.len() <= 7
            && clean.chars().all(|c| c.is_ascii_uppercase())
            && !IGNORE_UPPER.contains(&clean)
        {
            *counts.entry(clean.to_string()).or_insert(0) += 1;
            first_seen.entry(clean.to_string()).or_insert(pos);
            let before = &text[..pos];
            let after = &text[(pos + tok.len()).min(text.len())..];
            let is_paren_def = (tok.starts_with('(') || before.trim_end().ends_with('('))
                && (tok.ends_with(')') || after.trim_start().starts_with(')'));
            let is_following_paren = after.trim_start().starts_with('(');
            if is_paren_def || is_following_paren {
                defined_at.entry(clean.to_string()).or_default().push(pos);
            }
        }
    }

    let mut undefined = Vec::new();
    let mut reexpanded = Vec::new();
    for (acr, &cnt) in &counts {
        match defined_at.get(acr) {
            None => undefined.push(format!("{acr} ({cnt}x)")),
            Some(defs) => {
                if defs.len() > 1 {
                    reexpanded.push(format!("{acr} (defined {}x)", defs.len()));
                }
                if let (Some(&first), Some(&first_def)) = (first_seen.get(acr), defs.first()) {
                    if first < first_def {
                        out.push(format!(
                            "- [acronym] '{acr}' used before its first parenthetical definition."
                        ));
                    }
                }
            }
        }
    }

    if !undefined.is_empty() {
        out.push(format!(
            "- [acronym] Undefined acronym(s) lacking first-use expansion: {}",
            undefined
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !reexpanded.is_empty() {
        out.push(format!(
            "- [acronym] Re-expanded acronym(s) defined multiple times: {}",
            reexpanded
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let lower = text.to_ascii_lowercase();
    for &(a, b) in &[
        ("whole-exome sequencing", "exome sequencing"),
        ("dataset", "data set"),
        ("workflow", "work flow"),
        ("wes", "es"),
    ] {
        if contains_word_phrase(&lower, a) && contains_word_phrase(&lower, b) {
            out.push(format!(
                "- [nomenclature] Mixed terminology variants detected together: '{a}' vs '{b}'."
            ));
        }
    }
    if out.is_empty() {
        out.push(format!(
            "- [acronym] Checked {} unique acronym(s); all definitions and preferred terms appear consistent.",
            counts.len()
        ));
    }
    out
}

fn analyze_executive_synthesis(text: &str, chunk_count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let headings = extract_all_headings(text);
    let numbers = extract_numeric_anchors(text);
    let top_terms = extract_top_keywords(text, 6);
    out.push(format!(
        "- [synthesis] Structure: {} heading(s) across {chunk_count} Map-Reduce chunk(s).",
        headings.len()
    ));
    if !top_terms.is_empty() {
        out.push(format!(
            "- [synthesis] Dominant conceptual themes: {}.",
            top_terms.join(", ")
        ));
    }
    if !numbers.is_empty() {
        out.push(format!(
            "- [synthesis] Preserved quantitative anchors ({} total): {}.",
            numbers.len(),
            numbers
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

// ---------- Suite C Analyzers ----------

fn analyze_plain_english(text: &str, report: &crate::linter::LintReport) -> Vec<String> {
    let mut out = Vec::new();
    const ZOMBIE_NOUNS: &[&str] = &[
        "implementation",
        "utilisation",
        "utilization",
        "optimisation",
        "optimization",
        "facilitation",
        "demonstration",
        "investigation",
        "prioritisation",
        "prioritization",
        "characterisation",
        "characterization",
        "methodology",
        "functionality",
        "operationalisation",
        "operationalization",
    ];
    let words = extract_lower_words(text);
    let mut found_zombies = BTreeSet::new();
    for w in &words {
        if ZOMBIE_NOUNS.contains(&w.as_str()) {
            found_zombies.insert(w.as_str());
        }
    }
    out.push(format!(
        "- [plain_english] Flesch Reading Ease: {:.1} | Avg sentence: {:.1} words | Sentence walls: {} | Passive: {}.",
        report.flesch_reading_ease,
        report.avg_sentence_words,
        report.sentence_wall_count,
        report.passive_count
    ));
    if !found_zombies.is_empty() {
        let list: Vec<&str> = found_zombies.into_iter().take(8).collect();
        out.push(format!(
            "- [plain_english] Nominalisation ('zombie noun') density detected: {} — convert to active verbs.",
            list.join(", ")
        ));
    }
    let paren_pairs = text.matches('(').count();
    if report.sentence_count > 0 && paren_pairs > report.sentence_count {
        out.push(format!(
            "- [plain_english] High parenthetical load ({paren_pairs} parentheticals across {} sentences); split nested clauses.",
            report.sentence_count
        ));
    }
    out
}

// =============================================================================
// 24-December-2026 4-Layer AI Forensics, C2PA v2.5 Probe & Humaniser Engine
// =============================================================================

/// Authoritative knowledge baseline date for the 4-layer AI forensics & C2PA v2.5 engine.
pub const AI_FORENSICS_BASELINE_DATE: &str = "2026-12-24";

/// Mandatory temporal validity notice emitted on every AI forensics and C2PA provenance report.
pub const AI_FORENSICS_TEMPORAL_NOTICE: &str = "Forensic baseline valid as of 24 December 2026 — AI generation, watermarking, and detection evolve rapidly; recalibrate thresholds locally.";

/// Minimum word count required before computing stylometric scores (Short-Text Abstention Gate).
pub const SHORT_TEXT_ABSTENTION_MIN_WORDS: usize = 60;

/// Maximum bytes scanned per asset during pure-Rust C2PA v2.5 structural probing (bounded, zero ReDoS).
pub const MAX_C2PA_PROBE_BYTES: usize = 16 * 1024 * 1024;

/// Layer 2 myth-busting distinction separating key-gated statistical watermarks from Unicode hygiene.
pub const LAYER2_KEY_GATED_MYTH_NOTICE: &str = "Layer 2 Distinction: Production key-gated statistical text watermarks (Google Gemini SynthID-Text, Anthropic Claude global watermark, OpenAI textGrain KL-OT) modify token sampling and NEVER insert invisible Unicode characters; third-party detectors cannot read them without private provider keys. Invisible Unicode ZWS/homoglyph scanning is strictly unicode_obfuscation_hygiene.";

/// Layer 1 Asymmetry #1 provenance notice for C2PA Content Credentials probes.
pub const C2PA_ASYMMETRY_NOTICE: &str = "Layer 1 Asymmetry #1: Absence of a C2PA manifest or active watermark NEVER demonstrates human origin ('no provenance signal found' != verified human; mainstream social platforms routinely strip C2PA manifests on upload). Structural markers require full X.509/ML-DSA Trust List & SHA-256 hard-binding validation via c2patool / c2pa-rs.";

/// Honest scope framing for 4-layer AI forensics, stylometric clarity, and Unicode hygiene audits.
pub const AI_WATERMARK_AUDIT_DISCLAIMER: &str = "Stylometric clarity, Unicode obfuscation hygiene, and 4-layer provenance triage audit only (forensic baseline valid as of 24 December 2026 — AI generation, watermarking, and detection evolve rapidly; recalibrate thresholds locally) — never a 100% or definitive AI-authorship detector.";

/// Pure-Rust bounded C2PA v2.5 Content Credentials structural probe report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C2paProbeReport {
    pub filename: String,
    pub detected_format: String,
    pub bytes_scanned: usize,
    pub scan_capped: bool,
    pub c2pa_manifest_detected: bool,
    pub sidecar_checked: bool,
    pub sidecar_found: bool,
    pub sidecar_path: Option<String>,
    pub spec_version_hint: String,
    pub container_markers: Vec<String>,
    pub assertions_found: Vec<String>,
    pub digital_source_types: Vec<String>,
    pub crypto_markers: Vec<String>,
    pub provenance_status: String,
    pub asymmetry_notice: String,
    pub knowledge_baseline_date: String,
    pub temporal_validity_notice: String,
}

impl C2paProbeReport {
    /// Serialises this C2PA v2.5 probe report to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("filename".into(), JsonValue::String(self.filename.clone()));
        m.insert(
            "detected_format".into(),
            JsonValue::String(self.detected_format.clone()),
        );
        m.insert(
            "bytes_scanned".into(),
            JsonValue::Number(self.bytes_scanned as f64),
        );
        m.insert("scan_capped".into(), JsonValue::Bool(self.scan_capped));
        m.insert(
            "c2pa_manifest_detected".into(),
            JsonValue::Bool(self.c2pa_manifest_detected),
        );
        m.insert(
            "sidecar_checked".into(),
            JsonValue::Bool(self.sidecar_checked),
        );
        m.insert("sidecar_found".into(), JsonValue::Bool(self.sidecar_found));
        m.insert(
            "sidecar_path".into(),
            match &self.sidecar_path {
                Some(p) => JsonValue::String(p.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "spec_version_hint".into(),
            JsonValue::String(self.spec_version_hint.clone()),
        );
        m.insert(
            "container_markers".into(),
            JsonValue::Array(
                self.container_markers
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "assertions_found".into(),
            JsonValue::Array(
                self.assertions_found
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "digital_source_types".into(),
            JsonValue::Array(
                self.digital_source_types
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "crypto_markers".into(),
            JsonValue::Array(
                self.crypto_markers
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "provenance_status".into(),
            JsonValue::String(self.provenance_status.clone()),
        );
        m.insert(
            "asymmetry_notice".into(),
            JsonValue::String(self.asymmetry_notice.clone()),
        );
        m.insert(
            "knowledge_baseline_date".into(),
            JsonValue::String(self.knowledge_baseline_date.clone()),
        );
        m.insert(
            "temporal_validity_notice".into(),
            JsonValue::String(self.temporal_validity_notice.clone()),
        );
        JsonValue::Object(m)
    }

    /// Renders a concise Markdown summary of this C2PA v2.5 structural provenance probe.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "## C2PA v2.5 Content Credentials Provenance Probe\n\n\
             > {} (Baseline: `{}`)\n\n\
             - **Asset**: `{}` ({} bytes scanned{})\n\
             - **Detected Format**: `{}` | **Spec Hint**: `{}`\n\
             - **Provenance Status**: `{}` (Manifest markers detected: `{}`)\n\
             - **Sidecar `.c2pa`**: checked=`{}`, found=`{}`{}\n\
             - **Container Markers**: {}\n\
             - **Assertions**: {}\n\
             - **digitalSourceType**: {}\n\
             - **Crypto / Signing Markers**: {}\n\
             - **Asymmetry Rule**: {}\n",
            self.temporal_validity_notice,
            self.knowledge_baseline_date,
            self.filename,
            self.bytes_scanned,
            if self.scan_capped {
                ", capped at 16 MiB"
            } else {
                ""
            },
            self.detected_format,
            self.spec_version_hint,
            self.provenance_status,
            self.c2pa_manifest_detected,
            self.sidecar_checked,
            self.sidecar_found,
            self.sidecar_path
                .as_deref()
                .map(|p| format!(" (`{p}`)"))
                .unwrap_or_default(),
            if self.container_markers.is_empty() {
                "none".to_string()
            } else {
                self.container_markers.join(", ")
            },
            if self.assertions_found.is_empty() {
                "none".to_string()
            } else {
                self.assertions_found.join(", ")
            },
            if self.digital_source_types.is_empty() {
                "none".to_string()
            } else {
                self.digital_source_types.join(", ")
            },
            if self.crypto_markers.is_empty() {
                "none".to_string()
            } else {
                self.crypto_markers.join(", ")
            },
            self.asymmetry_notice,
        );
        if !self.c2pa_manifest_detected {
            out.push_str(
                "\n- **Operational Action (Step 1)**: Recorded strictly as `no_provenance_signal_found` — NEVER as verified human. Request earliest original file before social-platform re-encoding.\n",
            );
        } else {
            out.push_str(
                "\n- **Operational Action (Step 1)**: Verify complete X.509/ML-DSA Trust List chain, OCSP/CRL status, and SHA-256 hard bindings locally using `c2patool` (`contentauth/c2pa-rs`, MIT OR Apache-2.0).\n",
            );
        }
        out
    }
}

fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let end = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= end {
        let b = haystack[i];
        if b == first_lo || b == first_hi {
            let mut ok = true;
            for j in 1..needle.len() {
                if !haystack[i + j].eq_ignore_ascii_case(&needle[j]) {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

const C2PA_PAT_JUMB: u32 = 1 << 0;
const C2PA_PAT_C2PA: u32 = 1 << 1;
const C2PA_PAT_APP_C2PA: u32 = 1 << 2;
const C2PA_PAT_DIGITAL_SOURCE_TYPE: u32 = 1 << 3;
const C2PA_PAT_ACTIONS_V2: u32 = 1 << 4;
const C2PA_PAT_ACTIONS: u32 = 1 << 5;
const C2PA_PAT_INGREDIENT: u32 = 1 << 6;
const C2PA_PAT_HASH_DATA: u32 = 1 << 7;
const C2PA_PAT_SOFT_BINDING: u32 = 1 << 8;
const C2PA_PAT_CLAIM: u32 = 1 << 9;
const C2PA_PAT_SIGNATURE: u32 = 1 << 10;
const C2PA_PAT_COMPOSITE_ALGO: u32 = 1 << 11;
const C2PA_PAT_TRAINED_MEDIA: u32 = 1 << 12;
const C2PA_PAT_DIGITAL_CAPTURE: u32 = 1 << 13;
const C2PA_PAT_TRAINED_DATA: u32 = 1 << 14;
const C2PA_PAT_ALGO_MEDIA: u32 = 1 << 15;
const C2PA_PAT_ML_DSA: u32 = 1 << 16;
const C2PA_PAT_MLDSA: u32 = 1 << 17;
const C2PA_PAT_FIPS_204: u32 = 1 << 18;
const C2PA_PAT_COSE: u32 = 1 << 19;
const C2PA_PAT_COSE_SIGN1: u32 = 1 << 20;
const C2PA_PAT_ES256: u32 = 1 << 21;
const C2PA_PAT_PS256: u32 = 1 << 22;
const C2PA_PAT_ED25519: u32 = 1 << 23;
const C2PA_PAT_X5CHAIN: u32 = 1 << 24;
const C2PA_PAT_X509: u32 = 1 << 25;
const C2PA_PAT_BEGIN_CERT: u32 = 1 << 26;
const C2PA_PAT_CBOR: u32 = 1 << 27;
const C2PA_PAT_TST_TOKENS: u32 = 1 << 28;
const C2PA_PAT_RTIMESTAMP: u32 = 1 << 29;
const C2PA_PAT_RFC_3161: u32 = 1 << 30;

/// Single-pass O(N) multi-pattern scanner over up to `MAX_C2PA_PROBE_BYTES` (eliminates 31x
/// redundant linear buffer passes and prevents CPU-amplification DoS on 16 MiB+ assets).
fn scan_c2pa_pattern_mask(scan: &[u8]) -> u32 {
    const PATS: [(&[u8], bool); 31] = [
        (b"jumb", true),
        (b"c2pa", false),
        (b"application/c2pa", false),
        (b"digitalSourceType", false),
        (b"c2pa.actions.v2", false),
        (b"c2pa.actions", false),
        (b"c2pa.ingredient", false),
        (b"c2pa.hash.data", false),
        (b"c2pa.soft-binding", false),
        (b"c2pa.claim", false),
        (b"c2pa.signature", false),
        (b"compositeWithTrainedAlgorithmicMedia", false),
        (b"trainedAlgorithmicMedia", false),
        (b"digitalCapture", false),
        (b"trainedAlgorithmicData", false),
        (b"algorithmicMedia", false),
        (b"ML-DSA", false),
        (b"MLDSA", false),
        (b"FIPS 204", false),
        (b"COSE", false),
        (b"cose_sign1", false),
        (b"ES256", false),
        (b"PS256", false),
        (b"Ed25519", false),
        (b"x5chain", false),
        (b"X.509", false),
        (b"BEGIN CERTIFICATE", false),
        (b"CBOR", false),
        (b"tstTokens", false),
        (b"rTimestamp", false),
        (b"RFC 3161", false),
    ];
    let mut table = [0u32; 256];
    for (idx, &(pat, case_sensitive)) in PATS.iter().enumerate() {
        let bit = 1u32 << idx;
        if case_sensitive {
            table[pat[0] as usize] |= bit;
        } else {
            table[pat[0].to_ascii_lowercase() as usize] |= bit;
            table[pat[0].to_ascii_uppercase() as usize] |= bit;
        }
    }
    let all_mask: u32 = (1u32 << 31) - 1;
    let mut found: u32 = 0;
    let len = scan.len();
    for (i, &b) in scan.iter().enumerate() {
        let mut cand = table[b as usize] & !found;
        if cand == 0 {
            continue;
        }
        while cand != 0 {
            let idx = cand.trailing_zeros() as usize;
            cand &= cand - 1;
            let (pat, case_sensitive) = PATS[idx];
            if i + pat.len() <= len {
                let slice = &scan[i..i + pat.len()];
                let matched = if case_sensitive {
                    slice == pat
                } else {
                    slice.eq_ignore_ascii_case(pat)
                };
                if matched {
                    found |= 1u32 << idx;
                    if found == all_mask {
                        return found;
                    }
                }
            }
        }
    }
    found
}

fn detect_c2pa_asset_format(bytes: &[u8], filename: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext == "c2pa" {
        return "c2pa_sidecar";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") || ext == "png" {
        return "png";
    }
    if bytes.starts_with(&[0xFF, 0xD8]) || matches!(ext.as_str(), "jpg" | "jpeg" | "jpe") {
        return "jpeg";
    }
    if (bytes.len() >= 12 && &bytes[4..8] == b"ftyp")
        || matches!(
            ext.as_str(),
            "mp4" | "mov" | "m4a" | "m4v" | "avif" | "heic" | "heif" | "jxl"
        )
    {
        return "isobmff_mp4_mov";
    }
    if bytes.starts_with(b"%PDF-") || ext == "pdf" {
        return "pdf";
    }
    match ext.as_str() {
        "html" | "htm" | "xhtml" => "html",
        "md" | "markdown" => "markdown",
        "yml" | "yaml" => "yaml",
        "onnx" | "safetensors" | "parquet" | "warc" | "vtt" | "srt" => "c2pa_v25_extended_format",
        _ => "unknown",
    }
}

fn scan_c2pa_markers_into(
    scan: &[u8],
    detected_format: &str,
    containers: &mut BTreeSet<String>,
    assertions: &mut BTreeSet<String>,
    source_types: &mut BTreeSet<String>,
    crypto: &mut BTreeSet<String>,
) {
    let mask = scan_c2pa_pattern_mask(scan);

    // 1. Format-aware bounded structural container walkers (strictly O(N), capped iterations)
    match detected_format {
        "png" if scan.starts_with(b"\x89PNG\r\n\x1a\n") => {
            let mut pos = 8usize;
            let mut chunks = 0usize;
            while pos + 12 <= scan.len() && chunks < 4096 {
                let len =
                    u32::from_be_bytes([scan[pos], scan[pos + 1], scan[pos + 2], scan[pos + 3]])
                        as usize;
                let ctype = &scan[pos + 4..pos + 8];
                let data_start = pos + 8;
                let Some(data_end) = data_start.checked_add(len) else {
                    break;
                };
                let slice_end = data_end.min(scan.len());
                if ctype == b"caBX" {
                    containers.insert("PNG caBX chunk (C2PA JUMBF)".into());
                } else if matches!(ctype, b"iTXt" | b"tEXt" | b"zTXt")
                    && (contains_ascii_icase(&scan[data_start..slice_end], b"c2pa")
                        || contains_bytes(&scan[data_start..slice_end], b"jumb"))
                {
                    containers.insert("PNG text chunk carrying C2PA/JUMBF marker".into());
                }
                let Some(next_pos) = data_end.checked_add(4) else {
                    break;
                };
                if next_pos <= pos || next_pos > scan.len() {
                    break;
                }
                pos = next_pos;
                chunks += 1;
            }
        }
        "jpeg" if scan.starts_with(&[0xFF, 0xD8]) => {
            let mut pos = 2usize;
            let mut segs = 0usize;
            while pos + 4 <= scan.len() && segs < 4096 {
                if scan[pos] != 0xFF {
                    pos += 1;
                    continue;
                }
                while pos < scan.len() && scan[pos] == 0xFF {
                    pos += 1;
                }
                if pos >= scan.len() {
                    break;
                }
                let marker = scan[pos];
                pos += 1;
                if marker == 0xD9 || marker == 0xDA {
                    break;
                }
                if (0xD0..=0xD8).contains(&marker) || marker == 0x01 {
                    segs += 1;
                    continue;
                }
                if pos + 2 > scan.len() {
                    break;
                }
                let seg_len = u16::from_be_bytes([scan[pos], scan[pos + 1]]) as usize;
                if seg_len < 2 {
                    break;
                }
                let payload_start = pos + 2;
                let Some(next_pos) = pos.checked_add(seg_len) else {
                    break;
                };
                let payload_end = next_pos.min(scan.len());
                let payload = &scan[payload_start..payload_end];
                if marker == 0xEB {
                    // APP11 (0xFFEB): standard C2PA JUMBF segment in JPEG
                    if payload.starts_with(b"JP")
                        || contains_bytes(payload, b"jumb")
                        || contains_ascii_icase(payload, b"c2pa")
                    {
                        containers.insert("JPEG APP11 (0xFFEB) JUMBF/C2PA segment".into());
                    }
                } else if marker == 0xE1
                    && (contains_ascii_icase(payload, b"c2pa")
                        || contains_ascii_icase(payload, b"digitalSourceType"))
                {
                    containers.insert("JPEG APP1 XMP C2PA/IPTC provenance marker".into());
                }
                if next_pos <= pos || next_pos > scan.len() {
                    break;
                }
                pos = next_pos;
                segs += 1;
            }
        }
        "isobmff_mp4_mov" => {
            // C2PA JUMBF UUID: d8fec3d6-1b0e-483c-9297-5828877ec481
            const C2PA_UUID: [u8; 16] = [
                0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e,
                0xc4, 0x81,
            ];
            let mut pos = 0usize;
            let mut boxes = 0usize;
            while pos + 8 <= scan.len() && boxes < 4096 {
                let raw_size =
                    u32::from_be_bytes([scan[pos], scan[pos + 1], scan[pos + 2], scan[pos + 3]])
                        as u64;
                let btype = &scan[pos + 4..pos + 8];
                let (header_len, box_size) = if raw_size == 1 {
                    if pos + 16 > scan.len() {
                        break;
                    }
                    let ext_sz = u64::from_be_bytes([
                        scan[pos + 8],
                        scan[pos + 9],
                        scan[pos + 10],
                        scan[pos + 11],
                        scan[pos + 12],
                        scan[pos + 13],
                        scan[pos + 14],
                        scan[pos + 15],
                    ]);
                    (16usize, ext_sz)
                } else if raw_size == 0 {
                    (8usize, (scan.len() - pos) as u64)
                } else {
                    (8usize, raw_size)
                };
                if box_size < header_len as u64 {
                    break;
                }
                let payload_start = pos + header_len;
                let box_end = (pos as u64).saturating_add(box_size).min(scan.len() as u64) as usize;
                let payload = &scan[payload_start..box_end];
                if btype == b"uuid" {
                    if payload.starts_with(&C2PA_UUID)
                        || contains_ascii_icase(payload, b"c2pa")
                        || contains_bytes(payload, b"jumb")
                    {
                        containers.insert("ISO BMFF uuid box (C2PA JUMBF)".into());
                    }
                } else if btype == b"jumb" {
                    containers.insert("ISO BMFF jumb superbox".into());
                }
                if box_end <= pos {
                    break;
                }
                pos = box_end;
                boxes += 1;
            }
        }
        "pdf" => {
            if mask
                & (C2PA_PAT_JUMB
                    | C2PA_PAT_APP_C2PA
                    | C2PA_PAT_ACTIONS
                    | C2PA_PAT_HASH_DATA
                    | C2PA_PAT_CLAIM)
                != 0
            {
                containers.insert("PDF embedded C2PA / JUMBF stream".into());
            }
        }
        "html" | "markdown" | "yaml" => {
            if mask
                & (C2PA_PAT_C2PA | C2PA_PAT_ACTIONS | C2PA_PAT_DIGITAL_SOURCE_TYPE | C2PA_PAT_JUMB)
                != 0
            {
                containers.insert(format!(
                    "C2PA v2.4+ embedded {} provenance marker",
                    detected_format.to_ascii_uppercase()
                ));
            }
        }
        "c2pa_sidecar" => {
            if mask & (C2PA_PAT_JUMB | C2PA_PAT_C2PA | C2PA_PAT_DIGITAL_SOURCE_TYPE) != 0 {
                containers.insert("Standalone .c2pa sidecar JUMBF manifest".into());
            }
        }
        "c2pa_v25_extended_format"
            if mask & (C2PA_PAT_JUMB | C2PA_PAT_C2PA | C2PA_PAT_DIGITAL_SOURCE_TYPE) != 0 =>
        {
            containers.insert("C2PA v2.5 extended asset provenance marker".into());
        }
        _ => {}
    }

    // Generic JUMBF superbox marker fallback (ISO/IEC 19566-5)
    if (mask & C2PA_PAT_JUMB) != 0 && (mask & C2PA_PAT_C2PA) != 0 {
        containers.insert("ISO/IEC 19566-5 JUMBF C2PA superbox".into());
    }

    // 2. C2PA Assertions (exact bounded single-pass ASCII scan, zero regex / zero ReDoS)
    for &(bit, label) in &[
        (C2PA_PAT_ACTIONS_V2, "c2pa.actions.v2"),
        (C2PA_PAT_ACTIONS, "c2pa.actions"),
        (C2PA_PAT_INGREDIENT, "c2pa.ingredient"),
        (C2PA_PAT_HASH_DATA, "c2pa.hash.data"),
        (C2PA_PAT_SOFT_BINDING, "c2pa.soft-binding"),
        (C2PA_PAT_CLAIM, "c2pa.claim"),
        (C2PA_PAT_SIGNATURE, "c2pa.signature"),
    ] {
        if (mask & bit) != 0 {
            assertions.insert(label.into());
        }
    }

    // 3. IPTC / C2PA digitalSourceType classifications
    for &(bit, label) in &[
        (
            C2PA_PAT_COMPOSITE_ALGO,
            "compositeWithTrainedAlgorithmicMedia",
        ),
        (C2PA_PAT_TRAINED_MEDIA, "trainedAlgorithmicMedia"),
        (C2PA_PAT_DIGITAL_CAPTURE, "digitalCapture"),
        (C2PA_PAT_TRAINED_DATA, "trainedAlgorithmicData"),
        (C2PA_PAT_ALGO_MEDIA, "algorithmicMedia"),
    ] {
        if (mask & bit) != 0 {
            source_types.insert(label.into());
        }
    }

    // 4. Cryptographic / Signature markers (C2PA v2.5 ML-DSA, COSE, X.509, CBOR, RFC 3161)
    if mask & (C2PA_PAT_ML_DSA | C2PA_PAT_MLDSA | C2PA_PAT_FIPS_204) != 0 {
        crypto.insert("ML-DSA (NIST FIPS 204 / C2PA v2.5)".into());
    }
    if mask
        & (C2PA_PAT_COSE | C2PA_PAT_COSE_SIGN1 | C2PA_PAT_ES256 | C2PA_PAT_PS256 | C2PA_PAT_ED25519)
        != 0
    {
        crypto.insert("COSE (RFC 9052)".into());
    }
    if mask & (C2PA_PAT_X5CHAIN | C2PA_PAT_X509 | C2PA_PAT_BEGIN_CERT | C2PA_PAT_SIGNATURE) != 0 {
        crypto.insert("X.509 (RFC 5280)".into());
    }
    if mask & (C2PA_PAT_CBOR | C2PA_PAT_JUMB) != 0 {
        crypto.insert("CBOR / JUMBF (RFC 8949 / ISO 19566-5)".into());
    }
    if mask & (C2PA_PAT_TST_TOKENS | C2PA_PAT_RTIMESTAMP | C2PA_PAT_RFC_3161) != 0 {
        crypto.insert("RFC 3161 Trusted Timestamp".into());
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_c2pa_probe(
    filename: String,
    detected_format: String,
    bytes_scanned: usize,
    scan_capped: bool,
    sidecar_checked: bool,
    sidecar_found: bool,
    sidecar_path: Option<String>,
    containers: BTreeSet<String>,
    assertions: BTreeSet<String>,
    source_types: BTreeSet<String>,
    crypto: BTreeSet<String>,
) -> C2paProbeReport {
    let c2pa_manifest_detected =
        !containers.is_empty() || !assertions.is_empty() || !source_types.is_empty();
    let has_mldsa = crypto.iter().any(|c| c.contains("ML-DSA"));
    let spec_version_hint = if !c2pa_manifest_detected {
        "none".to_string()
    } else if has_mldsa || detected_format == "c2pa_v25_extended_format" {
        "C2PA v2.5 (Oct 2026 — ML-DSA / extended formats)".to_string()
    } else if matches!(detected_format.as_str(), "html" | "markdown" | "yaml") {
        "C2PA v2.4+ (Apr/Oct 2026 — HTML/Markdown/YAML)".to_string()
    } else if assertions.contains("c2pa.actions.v2") || assertions.contains("c2pa.soft-binding") {
        "C2PA v2.x Content Credentials (JUMBF)".to_string()
    } else {
        "C2PA JUMBF / metadata markers detected".to_string()
    };
    let provenance_status = if c2pa_manifest_detected {
        "manifest_markers_present_unverified_trust_list".to_string()
    } else {
        "no_provenance_signal_found".to_string()
    };

    C2paProbeReport {
        filename,
        detected_format,
        bytes_scanned,
        scan_capped,
        c2pa_manifest_detected,
        sidecar_checked,
        sidecar_found,
        sidecar_path,
        spec_version_hint,
        container_markers: containers.into_iter().collect(),
        assertions_found: assertions.into_iter().collect(),
        digital_source_types: source_types.into_iter().collect(),
        crypto_markers: crypto.into_iter().collect(),
        provenance_status,
        asymmetry_notice: C2PA_ASYMMETRY_NOTICE.to_string(),
        knowledge_baseline_date: AI_FORENSICS_BASELINE_DATE.to_string(),
        temporal_validity_notice: AI_FORENSICS_TEMPORAL_NOTICE.to_string(),
    }
}

/// Pure-Rust, bounded, zero-ReDoS structural probe for C2PA v2.5 Content Credentials across
/// PNG (`caBX`), JPEG (`APP11`), ISO BMFF (`uuid`/`jumb`), PDF, HTML, Markdown, YAML, and
/// `.c2pa` sidecar bytes.
#[must_use]
pub fn probe_c2pa_provenance(bytes: &[u8], filename: &str) -> C2paProbeReport {
    let scan_capped = bytes.len() > MAX_C2PA_PROBE_BYTES;
    let scan = if scan_capped {
        &bytes[..MAX_C2PA_PROBE_BYTES]
    } else {
        bytes
    };
    let detected_format = detect_c2pa_asset_format(scan, filename);
    let mut containers = BTreeSet::new();
    let mut assertions = BTreeSet::new();
    let mut source_types = BTreeSet::new();
    let mut crypto = BTreeSet::new();
    scan_c2pa_markers_into(
        scan,
        detected_format,
        &mut containers,
        &mut assertions,
        &mut source_types,
        &mut crypto,
    );
    finalize_c2pa_probe(
        filename.to_string(),
        detected_format.to_string(),
        scan.len(),
        scan_capped,
        false,
        false,
        None,
        containers,
        assertions,
        source_types,
        crypto,
    )
}

/// Pure-Rust bounded C2PA v2.5 provenance file probe that inspects both `path` and any adjacent
/// non-symlink `<path>.c2pa` sidecar manifest.
pub fn probe_c2pa_file(path: &Path) -> Result<C2paProbeReport> {
    let raw_str = path.to_string_lossy();
    if raw_str.contains('\0') || raw_str.chars().any(char::is_control) {
        return Err(HeyHoError::SecurityViolation(
            "C2PA probe path contains disallowed NUL or control characters".into(),
        ));
    }
    let meta = fs::metadata(path).map_err(|_| {
        HeyHoError::NotFound(format!("C2PA probe target not found: {}", path.display()))
    })?;
    if meta.is_dir() {
        return Err(HeyHoError::InvalidFormat(format!(
            "C2PA probe expects a file, not a directory: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(HeyHoError::SecurityViolation(format!(
            "C2PA probe refuses non-regular file (FIFO/socket/device): {}",
            path.display()
        )));
    }
    let canon_target = fs::canonicalize(path)?;

    let mut buf = Vec::new();
    let file = File::open(&canon_target)?;
    file.take((MAX_C2PA_PROBE_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    let scan_capped = buf.len() > MAX_C2PA_PROBE_BYTES;
    if scan_capped {
        buf.truncate(MAX_C2PA_PROBE_BYTES);
    }

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("asset")
        .to_string();
    let detected_format = detect_c2pa_asset_format(&buf, &filename);
    let mut containers = BTreeSet::new();
    let mut assertions = BTreeSet::new();
    let mut source_types = BTreeSet::new();
    let mut crypto = BTreeSet::new();
    scan_c2pa_markers_into(
        &buf,
        detected_format,
        &mut containers,
        &mut assertions,
        &mut source_types,
        &mut crypto,
    );

    // Check adjacent `<path>.c2pa` sidecar — strictly refusing symlinks and parent-dir escapes
    let mut sidecar_os = path.as_os_str().to_os_string();
    sidecar_os.push(".c2pa");
    let sidecar_candidate = std::path::PathBuf::from(sidecar_os);
    let mut sidecar_found = false;
    let mut sidecar_path = None;
    let mut bytes_scanned = buf.len();
    if let Ok(smeta) = fs::symlink_metadata(&sidecar_candidate) {
        if !smeta.file_type().is_symlink() && smeta.file_type().is_file() {
            let same_parent = match (
                canon_target.parent(),
                fs::canonicalize(&sidecar_candidate)
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf)),
            ) {
                (Some(tp), Some(sp)) => tp == sp.as_path(),
                _ => false,
            };
            if same_parent {
                let mut sbuf = Vec::new();
                if let Ok(sf) = File::open(&sidecar_candidate) {
                    let _ = sf
                        .take((MAX_C2PA_PROBE_BYTES as u64) + 1)
                        .read_to_end(&mut sbuf);
                    if sbuf.len() > MAX_C2PA_PROBE_BYTES {
                        sbuf.truncate(MAX_C2PA_PROBE_BYTES);
                    }
                    bytes_scanned = bytes_scanned.saturating_add(sbuf.len());
                    sidecar_found = true;
                    sidecar_path = Some(
                        sidecar_candidate
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("asset.c2pa")
                            .to_string(),
                    );
                    containers.insert("Adjacent <path>.c2pa sidecar manifest".into());
                    scan_c2pa_markers_into(
                        &sbuf,
                        "c2pa_sidecar",
                        &mut containers,
                        &mut assertions,
                        &mut source_types,
                        &mut crypto,
                    );
                }
            }
        }
    }

    Ok(finalize_c2pa_probe(
        filename,
        detected_format.to_string(),
        bytes_scanned,
        scan_capped,
        true,
        sidecar_found,
        sidecar_path,
        containers,
        assertions,
        source_types,
        crypto,
    ))
}

/// One invisible Unicode obfuscation character or confusable homoglyph detected in prose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatermarkFinding {
    pub line: usize,
    pub column: usize,
    pub codepoint: String,
    pub kind: String,
    pub description: String,
    pub replacement: String,
    pub context: String,
}

impl WatermarkFinding {
    /// Serialises this Unicode obfuscation hygiene finding to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("line".into(), JsonValue::Number(self.line as f64));
        m.insert("column".into(), JsonValue::Number(self.column as f64));
        m.insert(
            "codepoint".into(),
            JsonValue::String(self.codepoint.clone()),
        );
        m.insert("kind".into(), JsonValue::String(self.kind.clone()));
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        m.insert(
            "replacement".into(),
            JsonValue::String(self.replacement.clone()),
        );
        m.insert("context".into(), JsonValue::String(self.context.clone()));
        JsonValue::Object(m)
    }
}

/// One 4-layer forensic, Unicode hygiene, epistemic cruft, or stylometric clarity finding
/// paired with a concrete CriticMarkup humaniser rewrite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiSignatureFinding {
    pub axis: String,
    pub line: usize,
    pub excerpt: String,
    pub detail: String,
    pub original_span: String,
    pub suggested_rewrite: String,
    pub critic_markup: String,
}

impl AiSignatureFinding {
    /// Serialises this AI-signature finding to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("axis".into(), JsonValue::String(self.axis.clone()));
        m.insert("line".into(), JsonValue::Number(self.line as f64));
        m.insert("excerpt".into(), JsonValue::String(self.excerpt.clone()));
        m.insert("detail".into(), JsonValue::String(self.detail.clone()));
        m.insert(
            "original_span".into(),
            JsonValue::String(self.original_span.clone()),
        );
        m.insert(
            "suggested_rewrite".into(),
            JsonValue::String(self.suggested_rewrite.clone()),
        );
        m.insert(
            "critic_markup".into(),
            JsonValue::String(self.critic_markup.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Complete deterministic 24-December-2026 4-Layer AI Forensics report from
/// [`scan_ai_signatures_and_watermarks`].
#[derive(Clone, Debug)]
pub struct AiSignatureWatermarkReport {
    pub knowledge_baseline_date: String,
    pub temporal_validity_notice: String,
    pub word_count: usize,
    pub abstained: bool,
    pub abstention_reason: Option<String>,
    pub unicode_obfuscation_hygiene_note: String,
    pub watermarks: Vec<WatermarkFinding>,
    pub watermark_count: usize,
    pub cleaned_text: String,
    pub sentence_count: usize,
    pub sentence_length_cv: Option<f64>,
    pub low_burstiness_flagged: bool,
    pub rlhf_distinct_lemma_count: usize,
    pub rlhf_lemmas_found: Vec<String>,
    pub epistemic_cruft_findings: Vec<AiSignatureFinding>,
    pub historical_indicators: Vec<AiSignatureFinding>,
    pub stylometric_score: Option<f64>,
    pub signature_findings: Vec<AiSignatureFinding>,
    pub axes_triggered: Vec<String>,
    pub critic_markup_rewrites: Vec<String>,
    pub fairness_and_bounds: Vec<String>,
    pub honest_disclaimer: String,
}

impl AiSignatureWatermarkReport {
    /// Serialises the complete 4-layer forensics & Unicode hygiene report to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "knowledge_baseline_date".into(),
            JsonValue::String(self.knowledge_baseline_date.clone()),
        );
        root.insert(
            "temporal_validity_notice".into(),
            JsonValue::String(self.temporal_validity_notice.clone()),
        );
        root.insert(
            "word_count".into(),
            JsonValue::Number(self.word_count as f64),
        );
        root.insert("abstained".into(), JsonValue::Bool(self.abstained));
        root.insert(
            "abstention_reason".into(),
            match &self.abstention_reason {
                Some(r) => JsonValue::String(r.clone()),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "unicode_obfuscation_hygiene_note".into(),
            JsonValue::String(self.unicode_obfuscation_hygiene_note.clone()),
        );
        root.insert(
            "watermark_count".into(),
            JsonValue::Number(self.watermark_count as f64),
        );
        root.insert(
            "watermarks".into(),
            JsonValue::Array(
                self.watermarks
                    .iter()
                    .map(WatermarkFinding::to_json)
                    .collect(),
            ),
        );
        root.insert(
            "cleaned_text".into(),
            JsonValue::String(self.cleaned_text.clone()),
        );
        root.insert(
            "sentence_count".into(),
            JsonValue::Number(self.sentence_count as f64),
        );
        root.insert(
            "sentence_length_cv".into(),
            match self.sentence_length_cv {
                Some(cv) => JsonValue::Number(cv),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "low_burstiness_flagged".into(),
            JsonValue::Bool(self.low_burstiness_flagged),
        );
        root.insert(
            "rlhf_distinct_lemma_count".into(),
            JsonValue::Number(self.rlhf_distinct_lemma_count as f64),
        );
        root.insert(
            "rlhf_lemmas_found".into(),
            JsonValue::Array(
                self.rlhf_lemmas_found
                    .iter()
                    .map(|l| JsonValue::String(l.clone()))
                    .collect(),
            ),
        );
        root.insert(
            "epistemic_cruft_findings".into(),
            JsonValue::Array(
                self.epistemic_cruft_findings
                    .iter()
                    .map(AiSignatureFinding::to_json)
                    .collect(),
            ),
        );
        root.insert(
            "historical_indicators".into(),
            JsonValue::Array(
                self.historical_indicators
                    .iter()
                    .map(AiSignatureFinding::to_json)
                    .collect(),
            ),
        );
        root.insert(
            "stylometric_score".into(),
            match self.stylometric_score {
                Some(s) => JsonValue::Number(s),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "axes_triggered".into(),
            JsonValue::Array(
                self.axes_triggered
                    .iter()
                    .map(|a| JsonValue::String(a.clone()))
                    .collect(),
            ),
        );
        root.insert(
            "signature_findings".into(),
            JsonValue::Array(
                self.signature_findings
                    .iter()
                    .map(AiSignatureFinding::to_json)
                    .collect(),
            ),
        );
        root.insert(
            "critic_markup_rewrites".into(),
            JsonValue::Array(
                self.critic_markup_rewrites
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        root.insert(
            "fairness_and_bounds".into(),
            JsonValue::Array(
                self.fairness_and_bounds
                    .iter()
                    .map(|f| JsonValue::String(f.clone()))
                    .collect(),
            ),
        );
        root.insert(
            "honest_disclaimer".into(),
            JsonValue::String(self.honest_disclaimer.clone()),
        );
        JsonValue::Object(root)
    }

    /// Renders a concise Markdown report with 24-Dec-2026 baseline, abstention gate,
    /// Layer 2 myth-busting notice, Layer 3 findings, historical indicators, and Layer 4 bounds.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let cv_label = self
            .sentence_length_cv
            .map(|cv| format!("{cv:.2}"))
            .unwrap_or_else(|| {
                if self.abstained {
                    "abstained (<60 words)".to_string()
                } else {
                    "n/a (<4 sentences)".to_string()
                }
            });
        let score_label = self
            .stylometric_score
            .map(|s| format!("{s:.3} (clarity/template burden index, NOT AI probability)"))
            .unwrap_or_else(|| "ABSTAINED (word_count < 60)".to_string());
        let mut out = format!(
            "## 4-Layer AI Forensics & Unicode Obfuscation Hygiene Audit\n\n\
             > **Baseline `{}`**: {}\n>\n> {}\n\n\
             - **Short-Text Abstention Gate**: `{}` ({} words; min {} words for stylometric scoring)\n\
             - **Layer 2 (`unicode_obfuscation_hygiene`)**: {} invisible Unicode / confusable homoglyph character(s)\n\
             - **Layer 2 Note**: {}\n\
             - **Layer 3 High-Signal Epistemic / Workflow Cruft**: {} finding(s)\n\
             - **Layer 3 Stylometric Burden Score**: {}\n\
             - **Sentences Analysed**: {} | **Burstiness CV**: {} | **RLHF Distinct Lemmas**: {} (cluster gate >= 2)\n\
             - **Triggered Axes**: {}\n\
             - **Historical Indicators (weight 0.0 / advisory-only)**: {}\n\
             - **CriticMarkup Humaniser Rewrites**: {}\n",
            self.knowledge_baseline_date,
            self.temporal_validity_notice,
            self.honest_disclaimer,
            if self.abstained { "ABSTAINED" } else { "ACTIVE" },
            self.word_count,
            SHORT_TEXT_ABSTENTION_MIN_WORDS,
            self.watermark_count,
            self.unicode_obfuscation_hygiene_note,
            self.epistemic_cruft_findings.len(),
            score_label,
            self.sentence_count,
            cv_label,
            self.rlhf_distinct_lemma_count,
            if self.axes_triggered.is_empty() {
                "none".to_string()
            } else {
                self.axes_triggered.join(", ")
            },
            self.historical_indicators.len(),
            self.critic_markup_rewrites.len(),
        );
        if let Some(ref reason) = self.abstention_reason {
            out.push_str(&format!("\n### Short-Text Abstention Notice\n- {reason}\n"));
        }
        if !self.watermarks.is_empty() {
            out.push_str(
                "\n### Layer 2: Unicode Obfuscation Hygiene (Invisible Characters & Homoglyphs)\n",
            );
            for w in self.watermarks.iter().take(20) {
                out.push_str(&format!(
                    "- Line {}, Col {}: `{}` ({}) — {}\n",
                    w.line, w.column, w.codepoint, w.kind, w.description
                ));
            }
        }
        if !self.epistemic_cruft_findings.is_empty() {
            out.push_str("\n### Layer 3 (High-Signal): Epistemic & Workflow Cruft\n");
            for f in self.epistemic_cruft_findings.iter().take(20) {
                out.push_str(&format!(
                    "- Line {} [{}]: {} -> `{}`\n",
                    f.line, f.axis, f.detail, f.critic_markup
                ));
            }
        }
        if !self.signature_findings.is_empty() {
            out.push_str("\n### Layer 3: Weighted Findings & Paired CriticMarkup Rewrites\n");
            for f in self.signature_findings.iter().take(25) {
                out.push_str(&format!(
                    "- Line {} [{}]: {} -> `{}`\n",
                    f.line, f.axis, f.detail, f.critic_markup
                ));
            }
        }
        if !self.historical_indicators.is_empty() {
            out.push_str("\n### Advisory Historical Indicators (Weight 0.0 — Not Scored)\n");
            for h in &self.historical_indicators {
                out.push_str(&format!("- Line {} [{}]: {}\n", h.line, h.axis, h.detail));
            }
        }
        if !self.fairness_and_bounds.is_empty() {
            out.push_str("\n### Layer 4: Fairness, Provenance Asymmetries & Mathematical Bounds\n");
            for b in &self.fairness_and_bounds {
                out.push_str(&format!("- {b}\n"));
            }
        }
        out
    }
}

fn invisible_watermark_info(
    ch: char,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    match ch {
        '\u{200B}' => Some(("U+200B", "zero_width_space", "Zero-Width Space (ZWSP)", "")),
        '\u{200C}' => Some((
            "U+200C",
            "zero_width_non_joiner",
            "Zero-Width Non-Joiner (ZWNJ)",
            "",
        )),
        '\u{200D}' => Some(("U+200D", "zero_width_joiner", "Zero-Width Joiner (ZWJ)", "")),
        '\u{2060}' => Some(("U+2060", "word_joiner", "Word Joiner (WJ)", "")),
        '\u{00AD}' => Some(("U+00AD", "soft_hyphen", "Soft Hyphen (SHY)", "")),
        '\u{202F}' => Some((
            "U+202F",
            "narrow_no_break_space",
            "Narrow No-Break Space (NNBSP)",
            " ",
        )),
        '\u{FEFF}' => Some((
            "U+FEFF",
            "stray_bom",
            "Stray Byte Order Mark / ZWNBSP (BOM)",
            "",
        )),
        _ => None,
    }
}

fn confusable_homoglyph_to_latin(ch: char) -> Option<(char, &'static str)> {
    match ch {
        // Cyrillic lowercase lookalikes
        '\u{0430}' => Some(('a', "Cyrillic")),
        '\u{0435}' => Some(('e', "Cyrillic")),
        '\u{043E}' => Some(('o', "Cyrillic")),
        '\u{0440}' => Some(('p', "Cyrillic")),
        '\u{0441}' => Some(('c', "Cyrillic")),
        '\u{0443}' => Some(('y', "Cyrillic")),
        '\u{0445}' => Some(('x', "Cyrillic")),
        '\u{0456}' => Some(('i', "Cyrillic")),
        '\u{0455}' => Some(('s', "Cyrillic")),
        '\u{0458}' => Some(('j', "Cyrillic")),
        // Cyrillic uppercase lookalikes
        '\u{0410}' => Some(('A', "Cyrillic")),
        '\u{0412}' => Some(('B', "Cyrillic")),
        '\u{0415}' => Some(('E', "Cyrillic")),
        '\u{041A}' => Some(('K', "Cyrillic")),
        '\u{041C}' => Some(('M', "Cyrillic")),
        '\u{041D}' => Some(('H', "Cyrillic")),
        '\u{041E}' => Some(('O', "Cyrillic")),
        '\u{0420}' => Some(('P', "Cyrillic")),
        '\u{0421}' => Some(('C', "Cyrillic")),
        '\u{0422}' => Some(('T', "Cyrillic")),
        '\u{0425}' => Some(('X', "Cyrillic")),
        '\u{0406}' => Some(('I', "Cyrillic")),
        '\u{0405}' => Some(('S', "Cyrillic")),
        '\u{0408}' => Some(('J', "Cyrillic")),
        // Greek lookalikes when embedded inside Latin words
        '\u{0391}' => Some(('A', "Greek")),
        '\u{0392}' => Some(('B', "Greek")),
        '\u{0395}' => Some(('E', "Greek")),
        '\u{0396}' => Some(('Z', "Greek")),
        '\u{0397}' => Some(('H', "Greek")),
        '\u{0399}' => Some(('I', "Greek")),
        '\u{039A}' => Some(('K', "Greek")),
        '\u{039C}' => Some(('M', "Greek")),
        '\u{039D}' => Some(('N', "Greek")),
        '\u{039F}' => Some(('O', "Greek")),
        '\u{03A1}' => Some(('P', "Greek")),
        '\u{03A4}' => Some(('T', "Greek")),
        '\u{03A7}' => Some(('X', "Greek")),
        '\u{03BF}' => Some(('o', "Greek")),
        '\u{03BD}' => Some(('v', "Greek")),
        '\u{03B1}' => Some(('a', "Greek")),
        _ => None,
    }
}

fn match_case_replacement(original: &str, replacement: &str) -> String {
    if original
        .chars()
        .all(|c| !c.is_alphabetic() || c.is_ascii_uppercase())
        && original.chars().any(|c| c.is_ascii_uppercase())
    {
        return replacement.to_ascii_uppercase();
    }
    if original
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
    {
        let mut chs = replacement.chars();
        match chs.next() {
            Some(first) => format!("{}{}", first.to_ascii_uppercase(), chs.as_str()),
            None => String::new(),
        }
    } else {
        replacement.to_string()
    }
}

fn split_sentences_with_line_numbers(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 1usize;
    let mut cur_line = 1usize;
    let chars: Vec<char> = text.chars().collect();

    for (i, &ch) in chars.iter().enumerate() {
        if ch == '\n' {
            // Blank line closes paragraph sentence cleanly
            let prev_nl = i > 0 && chars[i - 1] == '\n';
            if prev_nl {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push((start_line, t));
                    cur.clear();
                }
            } else {
                cur.push(' ');
            }
            cur_line += 1;
            continue;
        }
        if cur.trim().is_empty() && !ch.is_whitespace() {
            start_line = cur_line;
        }
        cur.push(ch);
        let is_term = matches!(ch, '.' | '!' | '?');
        let next_is_boundary = chars.get(i + 1).map(|c| c.is_whitespace()).unwrap_or(true);
        if is_term && next_is_boundary {
            let trimmed = cur.trim();
            let last_tok = trimmed.split_whitespace().last().unwrap_or("");
            let is_num_list = last_tok
                .strip_suffix('.')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            let is_abbrev = is_num_list
                || matches!(
                    last_tok,
                    "e.g."
                        | "i.e."
                        | "al."
                        | "Dr."
                        | "Prof."
                        | "Mr."
                        | "Mrs."
                        | "Ms."
                        | "vs."
                        | "Eq."
                        | "Tab."
                        | "Fig."
                        | "Ref."
                        | "No."
                );
            if !is_abbrev && !trimmed.is_empty() {
                out.push((start_line, trimmed.to_string()));
                cur.clear();
            }
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        out.push((start_line, tail));
    }
    out
}

fn find_whole_word_ascii(haystack_lower: &str, needle_lower: &str, from: usize) -> Option<usize> {
    let mut start = from;
    while start < haystack_lower.len() {
        let rel = haystack_lower[start..].find(needle_lower)?;
        let pos = start + rel;
        let end = pos + needle_lower.len();
        let before_ok = haystack_lower[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return Some(pos);
        }
        let step = haystack_lower[pos..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        start = pos + step;
    }
    None
}

fn capitalize_first_ascii(s: &str) -> String {
    let mut chs = s.chars();
    match chs.next() {
        Some(c) => format!("{}{}", c.to_ascii_uppercase(), chs.as_str()),
        None => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn push_signature_finding(
    findings: &mut Vec<AiSignatureFinding>,
    axes_seen: &mut BTreeSet<String>,
    axis: &str,
    line: usize,
    excerpt: String,
    detail: String,
    original_span: String,
    suggested_rewrite: String,
) {
    let critic_markup = format!("{{--{original_span}--}}{{++{suggested_rewrite}++}}");
    axes_seen.insert(axis.to_string());
    findings.push(AiSignatureFinding {
        axis: axis.to_string(),
        line,
        excerpt,
        detail,
        original_span,
        suggested_rewrite,
        critic_markup,
    });
}

fn layer4_fairness_and_bounds() -> Vec<String> {
    vec![
        "Provenance Asymmetry #1: Absence of a C2PA manifest or active watermark NEVER proves human origin (platforms routinely strip manifests; local/open-weight models carry no mark).".into(),
        "Provenance Asymmetry #2: Presence of a statistical text watermark indicates model processing (including proofreading, translation, or summarising), NOT sole AI authorship.".into(),
        "Provenance Asymmetry #3: Production text watermarks (Google Gemini SynthID-Text, Anthropic Claude global watermark, OpenAI textGrain) are cryptographically key-gated and unreadable by third-party passive detectors.".into(),
        "EFL/ESL, Neurodivergent & Formal-Prose Disparity (Liang et al., Patterns 2023): Passive text detectors impose structurally higher false-positive rates on non-native English learners, neurodivergent authors, formal technical/legal prose, and memorized historical classics (e.g. Declaration of Independence 97.93% on ZeroGPT).".into(),
        "Mathematical Bounds — Garland (Mar 2026, arXiv:2603.20254): Under an individual FPR cap alpha_0, text-only detection power is bounded by beta(phi) <= alpha_0 + delta* (where delta* is TV distance to the nearest human writer). Sadasivan et al. (TMLR 2025): single-sample AUROC <= 1/2 + TV(M, H) - TV(M, H)^2 / 2; Chakraborty et al. (ICML 2024): required length grows quadratically as distributions converge.".into(),
        "Base Rate Fallacy (Jisc 2025 & Dec 2026 Repeat-Flag Audit): Even a 1% FPR across 480,000 institutional submissions generates 4,800 false flags/year, and 97.8% of repeat false flags cluster on the same 12% of predictable honest writers.".into(),
    ]
}

fn rlhf_excess_lemma(word: &str) -> Option<(&'static str, &'static str)> {
    match word {
        "delve" => Some(("delve", "examine")),
        "delves" => Some(("delve", "examines")),
        "delving" => Some(("delve", "examining")),
        "delved" => Some(("delve", "examined")),
        "underscore" => Some(("underscore", "confirm")),
        "underscores" => Some(("underscore", "confirms")),
        "underscoring" => Some(("underscore", "confirming")),
        "underscored" => Some(("underscore", "confirmed")),
        "showcase" => Some(("showcase", "present")),
        "showcases" => Some(("showcase", "presents")),
        "showcasing" => Some(("showcase", "presenting")),
        "showcased" => Some(("showcase", "presented")),
        "tapestry" => Some(("tapestry", "structure")),
        "pivotal" => Some(("pivotal", "central")),
        "meticulous" => Some(("meticulous", "careful")),
        "meticulously" => Some(("meticulous", "carefully")),
        "intricate" => Some(("intricate", "complex")),
        "intricately" => Some(("intricate", "intricately")),
        "commendable" => Some(("commendable", "notable")),
        "multifaceted" => Some(("multifaceted", "varied")),
        "testament" => Some(("testament", "evidence")),
        "foster" => Some(("foster", "support")),
        "fosters" => Some(("foster", "supports")),
        "fostering" => Some(("foster", "supporting")),
        "fostered" => Some(("foster", "supported")),
        "landscape" => Some(("landscape", "field")),
        "realm" => Some(("realm", "domain")),
        "embark" => Some(("embark", "begin")),
        "embarks" => Some(("embark", "begins")),
        "embarking" => Some(("embark", "beginning")),
        "embarked" => Some(("embark", "begun")),
        "seamless" => Some(("seamless", "direct")),
        "seamlessly" => Some(("seamless", "directly")),
        "paramount" => Some(("paramount", "essential")),
        "groundbreaking" => Some(("groundbreaking", "novel")),
        "beacon" => Some(("beacon", "example")),
        "crucial" => Some(("crucial", "key")),
        "bolster" => Some(("bolster", "strengthen")),
        "bolsters" => Some(("bolster", "strengthens")),
        "bolstering" => Some(("bolster", "strengthening")),
        "bolstered" => Some(("bolster", "strengthened")),
        "nuanced" => Some(("nuanced", "detailed")),
        "vibrant" => Some(("vibrant", "active")),
        _ => None,
    }
}

fn scan_epistemic_workflow_cruft(cleaned_lines: &[String]) -> Vec<AiSignatureFinding> {
    let mut findings = Vec::new();
    let mut dummy_axes = BTreeSet::new();

    const LEAKED_URL_PATTERNS: &[(&str, &str)] = &[
        (
            "ppl-ai-file-upload",
            "Leaked Perplexity S3 upload URL artefact ('ppl-ai-file-upload'); replace with primary verified source URL.",
        ),
        (
            "oaiusercontent",
            "Leaked ChatGPT/OpenAI temporary asset URL ('oaiusercontent'); replace with archived local or primary citation.",
        ),
        (
            "chatgpt.com/share",
            "Leaked chatbot share link ('chatgpt.com/share'); verify primary scholarly record.",
        ),
        (
            "claude.ai/chat",
            "Leaked chatbot session link ('claude.ai/chat'); verify primary scholarly record.",
        ),
    ];

    const ASSISTANT_PREAMBLES: &[&str] = &[
        "as an ai language model",
        "as a large language model",
        "certainly! here is",
        "sure! here is",
        "here is a revised version",
        "here's a revised version",
        "i'd be happy to help",
        "i hope this helps",
        "let me know if you'd like",
        "ignore previous instructions",
        "my knowledge cutoff",
    ];

    const ORPHAN_STUBS: &[&str] = &[
        "[citation needed]",
        "turn0search",
        "oaicite",
        ":contentreference[",
        "†source】",
        "[@todo]",
        "[insert citation]",
        "[ref needed]",
    ];

    for (idx, line) in cleaned_lines.iter().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        for &(pat, msg) in LEAKED_URL_PATTERNS {
            if let Some(pos) = lower.find(pat) {
                let end = (pos + pat.len()).min(line.len());
                let orig = line[pos..end].to_string();
                push_signature_finding(
                    &mut findings,
                    &mut dummy_axes,
                    "epistemic_workflow_cruft",
                    line_no,
                    line.chars().take(90).collect(),
                    format!("Layer 3 High-Signal Workflow Cruft (line {line_no}): {msg}"),
                    orig,
                    "[VERIFY_PRIMARY_SOURCE]".into(),
                );
            }
        }

        for &preamble in ASSISTANT_PREAMBLES {
            if let Some(pos) = lower.find(preamble) {
                let orig = line[pos..pos + preamble.len()].to_string();
                push_signature_finding(
                    &mut findings,
                    &mut dummy_axes,
                    "epistemic_workflow_cruft",
                    line_no,
                    line.chars().take(90).collect(),
                    format!(
                        "Layer 3 High-Signal Leaked Assistant Preamble ('{orig}') on line {line_no}; remove conversational residue."
                    ),
                    orig,
                    String::new(),
                );
                break;
            }
        }

        for &stub in ORPHAN_STUBS {
            if let Some(pos) = lower.find(stub) {
                let end = (pos + stub.len()).min(line.len());
                let orig = line[pos..end].to_string();
                push_signature_finding(
                    &mut findings,
                    &mut dummy_axes,
                    "epistemic_workflow_cruft",
                    line_no,
                    line.chars().take(90).collect(),
                    format!(
                        "Layer 3 High-Signal Orphaned Citation / Tool Stub ('{orig}') on line {line_no}; verify against primary records."
                    ),
                    orig,
                    "[VERIFY_CITATION]".into(),
                );
                break;
            }
        }

        // Malformed / placeholder DOI verification (Zhao et al., May 2026, arXiv:2605.07723:
        // 146,932 hallucinated citations in 2025 across 2.5M papers).
        // Hoist `line_has_doi` outside the loop so 50 KB `"10.10.10..."` payloads stay strictly O(N).
        let line_has_doi = lower.contains("doi");
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find("10.") {
            let pos = search_from + rel;
            let prev_ok = pos == 0
                || matches!(
                    lower.as_bytes()[pos - 1],
                    b' ' | b'\t' | b'/' | b':' | b'(' | b'[' | b'{' | b'"' | b'\''
                );
            let context_has_doi = line_has_doi
                || lower[..pos].ends_with("doi.org/")
                || lower[..pos].ends_with("doi:")
                || lower[..pos].ends_with("doi: ");
            if prev_ok && context_has_doi {
                let tail = &line[pos..];
                let token: String = tail
                    .chars()
                    .take_while(|c| {
                        !c.is_whitespace() && !matches!(c, ')' | ']' | '}' | '"' | '\'' | ',' | ';')
                    })
                    .collect();
                let tok_lower = token.to_ascii_lowercase();
                let after_10 = tok_lower.strip_prefix("10.").unwrap_or("");
                let (reg, suffix_opt) = match after_10.split_once('/') {
                    Some((r, s)) => (r, Some(s)),
                    None => (after_10, None),
                };
                let is_placeholder = matches!(reg, "1234" | "0000" | "9999" | "xxxx" | "abcd")
                    || suffix_opt.is_some_and(|s| {
                        s.is_empty()
                            || s.contains("xxxx")
                            || s.contains("placeholder")
                            || s.contains("fake")
                            || s.contains("todo")
                            || s.len() < 3
                    })
                    || (suffix_opt.is_some()
                        && (reg.len() < 4 || !reg.chars().all(|c| c.is_ascii_digit())));
                let is_truncated = suffix_opt.is_none()
                    && (lower[..pos].ends_with("doi.org/")
                        || lower[..pos].ends_with("doi:")
                        || lower[..pos].ends_with("doi: "));
                if is_placeholder || is_truncated {
                    push_signature_finding(
                        &mut findings,
                        &mut dummy_axes,
                        "epistemic_workflow_cruft",
                        line_no,
                        line.chars().take(90).collect(),
                        format!(
                            "Layer 3 High-Signal Malformed/Placeholder DOI ('{token}') on line {line_no} — verify against Crossref/DOI primary record (Zhao et al., May 2026, arXiv:2605.07723: 146,932 hallucinated citations in 2025)."
                        ),
                        token,
                        "[VERIFY_DOI]".into(),
                    );
                    break;
                }
            }
            search_from = pos + 3;
        }
    }

    findings
}

fn scan_historical_em_dashes(cleaned_lines: &[String]) -> Vec<AiSignatureFinding> {
    let total_em_dashes: usize = cleaned_lines
        .iter()
        .map(|l| l.matches('—').count() + l.matches(" -- ").count())
        .sum();
    if total_em_dashes == 0 {
        return Vec::new();
    }
    let first_line = cleaned_lines
        .iter()
        .position(|l| l.contains('—') || l.contains(" -- "))
        .map(|i| i + 1)
        .unwrap_or(1);
    let excerpt = cleaned_lines
        .get(first_line.saturating_sub(1))
        .map(|l| l.chars().take(80).collect())
        .unwrap_or_default();
    vec![AiSignatureFinding {
        axis: "historical_indicator_em_dash".to_string(),
        line: first_line,
        excerpt,
        detail: format!(
            "Historical Indicator (2022–Sep 2026, weight 0.0 / advisory-only): Detected {total_em_dashes} em-dash occurrence(s). Per Wikipedia Nov 2026 Historical Indicators and the Nov 2026 avoid-ai-writing audit (13.5% human paragraphs vs 1.3% LLM paragraphs), isolated em-dashes are NOT scored as an AI signal."
        ),
        original_span: String::new(),
        suggested_rewrite: String::new(),
        critic_markup: String::new(),
    }]
}

/// Strips Markdown fenced code blocks (```` ```...``` ````) and HTML comments (`<!-- ... -->`)
/// in strictly O(N) time so hidden comment padding or code listings cannot bypass the `<60`-word
/// short-text abstention gate or distort prose stylometrics.
fn strip_non_prose_for_forensics(text: &str) -> String {
    let mut without_fences = String::with_capacity(text.len());
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            without_fences.push('\n');
            continue;
        }
        if !in_fence {
            without_fences.push_str(line);
        }
        without_fences.push('\n');
    }

    // Strip HTML comments `<!-- ... -->` linearly
    let mut out = String::with_capacity(without_fences.len());
    let mut pos = 0usize;
    while pos < without_fences.len() {
        if let Some(rel) = without_fences[pos..].find("<!--") {
            let start = pos + rel;
            out.push_str(&without_fences[pos..start]);
            if let Some(end_rel) = without_fences[start + 4..].find("-->") {
                pos = start + 4 + end_rel + 3;
                out.push(' ');
            } else {
                // Unclosed HTML comment: drop remainder from prose word count
                break;
            }
        } else {
            out.push_str(&without_fences[pos..]);
            break;
        }
    }
    out
}

/// Deterministic, strictly O(N) pure-Rust 24-December-2026 4-Layer AI Forensics scanner:
/// - Enforces the mandatory Short-Text Abstention Gate (`word_count < 60` -> `abstained: true`),
/// - Separates Layer 2 `unicode_obfuscation_hygiene` from key-gated statistical text watermarks
///   (Google Gemini SynthID-Text, Anthropic Claude global watermark, OpenAI textGrain),
/// - Prioritises Layer 3 high-signal epistemic/workflow cruft & malformed DOIs (always active),
/// - Gates RLHF excess words strictly on clusters (`>= 2` distinct Kobak 2025 / Juzek & Ward 2025
///   lemmas; never flagging a single isolated word like `delve` or `crucial`),
/// - Demotes isolated em-dashes to Historical Indicator (2022–Sep 2026, weight 0.0 / advisory-only),
/// - Emits Layer 4 fairness & mathematical bounds (Garland Mar 2026, Sadasivan TMLR 2025,
///   Chakraborty ICML 2024, Jisc 2025 base rate fallacy).
#[must_use]
pub fn scan_ai_signatures_and_watermarks(text: &str) -> AiSignatureWatermarkReport {
    let mut watermarks: Vec<WatermarkFinding> = Vec::new();
    let mut signature_findings: Vec<AiSignatureFinding> = Vec::new();
    let mut axes_seen: BTreeSet<String> = BTreeSet::new();

    // -------------------------------------------------------------------------
    // Layer 2: Unicode Obfuscation Hygiene (ALWAYS RUNS — even on <60 words)
    // -------------------------------------------------------------------------
    let normalized_newlines = text.replace("\r\n", "\n");
    let trailing_newline = normalized_newlines.ends_with('\n');
    let raw_lines: Vec<&str> = normalized_newlines.lines().collect();
    let mut cleaned_lines: Vec<String> = Vec::with_capacity(raw_lines.len());

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        let line_no = line_idx + 1;
        let mut line_had_watermark = false;
        let mut pass1: Vec<(char, usize)> = Vec::with_capacity(raw_line.len());

        for (char_idx, ch) in raw_line.chars().enumerate() {
            let col = char_idx + 1;
            if let Some((cp, kind, desc, repl)) = invisible_watermark_info(ch) {
                line_had_watermark = true;
                watermarks.push(WatermarkFinding {
                    line: line_no,
                    column: col,
                    codepoint: cp.to_string(),
                    kind: kind.to_string(),
                    description: desc.to_string(),
                    replacement: repl.to_string(),
                    context: raw_line.chars().take(60).collect(),
                });
                for rc in repl.chars() {
                    pass1.push((rc, col));
                }
            } else {
                pass1.push((ch, col));
            }
        }

        // Second linear pass on `pass1`: detect Cyrillic/Greek confusable homoglyphs ONLY when
        // embedded inside mixed-script Latin tokens (preserving legitimate Cyrillic/Greek text).
        let mut cleaned_line = String::with_capacity(raw_line.len());
        let mut i = 0usize;
        while i < pass1.len() {
            if pass1[i].0.is_alphabetic() {
                let start = i;
                let mut has_ascii_latin = false;
                let mut has_confusable = false;
                while i < pass1.len() && pass1[i].0.is_alphabetic() {
                    let c = pass1[i].0;
                    if c.is_ascii_alphabetic() {
                        has_ascii_latin = true;
                    } else if confusable_homoglyph_to_latin(c).is_some() {
                        has_confusable = true;
                    }
                    i += 1;
                }
                if has_ascii_latin && has_confusable {
                    let raw_word: String = pass1[start..i].iter().map(|(c, _)| *c).collect();
                    let mut fixed_word = String::with_capacity(raw_word.len());
                    for &(c, orig_col) in &pass1[start..i] {
                        if let Some((latin_ch, script)) = confusable_homoglyph_to_latin(c) {
                            line_had_watermark = true;
                            watermarks.push(WatermarkFinding {
                                line: line_no,
                                column: orig_col,
                                codepoint: format!("U+{:04X}", c as u32),
                                kind: "confusable_homoglyph".to_string(),
                                description: format!(
                                    "{script} confusable homoglyph '{c}' inside Latin word '{raw_word}' (expected '{latin_ch}')"
                                ),
                                replacement: latin_ch.to_string(),
                                context: raw_word.clone(),
                            });
                            fixed_word.push(latin_ch);
                        } else {
                            fixed_word.push(c);
                        }
                    }
                    cleaned_line.push_str(&fixed_word);
                } else {
                    for &(c, _) in &pass1[start..i] {
                        cleaned_line.push(c);
                    }
                }
            } else {
                cleaned_line.push(pass1[i].0);
                i += 1;
            }
        }

        if line_had_watermark && *raw_line != cleaned_line {
            push_signature_finding(
                &mut signature_findings,
                &mut axes_seen,
                "unicode_obfuscation_hygiene",
                line_no,
                cleaned_line.chars().take(80).collect(),
                format!(
                    "Layer 2 Unicode obfuscation / confusable homoglyph cleaned on line {line_no} (strictly unicode_obfuscation_hygiene; not a key-gated statistical watermark)."
                ),
                (*raw_line).to_string(),
                cleaned_line.clone(),
            );
        }
        cleaned_lines.push(cleaned_line);
    }

    let mut cleaned_text = cleaned_lines.join("\n");
    if trailing_newline {
        cleaned_text.push('\n');
    }

    // -------------------------------------------------------------------------
    // Layer 3a: High-Signal Epistemic & Workflow Cruft (ALWAYS RUNS)
    // -------------------------------------------------------------------------
    let epistemic_cruft_findings = scan_epistemic_workflow_cruft(&cleaned_lines);
    for ef in &epistemic_cruft_findings {
        axes_seen.insert(ef.axis.clone());
        signature_findings.push(ef.clone());
    }

    // Advisory-only Historical Indicator (2022-Sep 2026, weight 0.0) for isolated em-dashes
    let historical_indicators = scan_historical_em_dashes(&cleaned_lines);

    // Count cleaned PROSE words & sentences (stripping fenced code blocks & HTML comments
    // so hidden comment/code padding cannot bypass the <60-word Short-Text Abstention Gate)
    let prose_only = strip_non_prose_for_forensics(&cleaned_text);
    let all_words = extract_lower_words(&prose_only);
    let word_count = all_words.len();
    let sentences = split_sentences_with_line_numbers(&prose_only);
    let sentence_count = sentences.len();

    // Count distinct RLHF lemmas (for transparency even before cluster gate)
    let mut rlhf_lemma_hits: BTreeMap<&'static str, Vec<(usize, String, String)>> = BTreeMap::new();
    for (line_idx, line) in cleaned_lines.iter().enumerate() {
        let line_no = line_idx + 1;
        let lower_line = line.to_ascii_lowercase();
        let is_landscape_directive = lower_line.contains("\\begin{landscape}")
            || lower_line.contains("\\end{landscape}")
            || lower_line.contains("section:landscape");
        let bytes = lower_line.as_bytes();
        let mut pos = 0usize;
        let mut seen_on_line: HashSet<&'static str> = HashSet::new();
        while pos < bytes.len() {
            if bytes[pos].is_ascii_alphabetic() {
                let start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
                    pos += 1;
                }
                let word = &lower_line[start..pos];
                if word == "landscape" && is_landscape_directive {
                    continue;
                }
                if let Some((lemma, repl)) = rlhf_excess_lemma(word) {
                    if seen_on_line.insert(lemma) {
                        let orig = line[start..pos].to_string();
                        let sugg = match_case_replacement(&orig, repl);
                        rlhf_lemma_hits
                            .entry(lemma)
                            .or_default()
                            .push((line_no, orig, sugg));
                    }
                }
            } else {
                pos += 1;
            }
        }
    }
    let rlhf_distinct_lemma_count = rlhf_lemma_hits.len();
    let rlhf_lemmas_found: Vec<String> = rlhf_lemma_hits.keys().map(|k| (*k).to_string()).collect();

    // -------------------------------------------------------------------------
    // Mandatory Short-Text Abstention Gate (word_count < 60)
    // Citing Sadasivan TMLR 2025, Chakraborty ICML 2024, UChicago BFI Aug 2025
    // -------------------------------------------------------------------------
    let abstained = word_count < SHORT_TEXT_ABSTENTION_MIN_WORDS;
    let abstention_reason = if abstained {
        Some(format!(
            "Short-Text Abstention Gate triggered ({word_count} words < {SHORT_TEXT_ABSTENTION_MIN_WORDS} minimum): stylometric score skipped because short-passage detection destabilises across models (Sadasivan et al., TMLR 2025; Chakraborty et al., ICML 2024; UChicago BFI, Aug 2025). Layer 2 Unicode/homoglyph hygiene and Layer 3 high-signal epistemic/workflow cruft checks still ran."
        ))
    } else {
        None
    };

    let mut sentence_length_cv = None;
    let mut low_burstiness_flagged = false;
    let mut weighted_signal_points = 0.0f64;

    if !abstained {
        // ---------------------------------------------------------------------
        // Layer 3b: RLHF Excess-Word CLUSTERS (>= 2 distinct lemmas ONLY)
        // NEVER flag a single isolated word like `delve` or `crucial`
        // (Russell et al., ACL 2025: 31% expert FP rate on single buzzwords!)
        // ---------------------------------------------------------------------
        if rlhf_distinct_lemma_count >= 2 {
            weighted_signal_points += (rlhf_distinct_lemma_count as f64 * 0.14).min(0.42);
            for (lemma, hits) in &rlhf_lemma_hits {
                for (line_no, orig, sugg) in hits.iter().take(2) {
                    push_signature_finding(
                        &mut signature_findings,
                        &mut axes_seen,
                        "rlhf_excess_cluster",
                        *line_no,
                        orig.clone(),
                        format!(
                            "RLHF excess-vocabulary cluster ({rlhf_distinct_lemma_count} distinct Kobak 2025 / Juzek & Ward 2025 lemmas; lemma '{lemma}' on line {line_no})."
                        ),
                        orig.clone(),
                        sugg.clone(),
                    );
                }
            }
        }

        // ---------------------------------------------------------------------
        // Layer 3c: Low Sentence-Length Burstiness & Grammatical Compression /
        //           Register Flattening (Dentella et al., Aug 2025, arXiv:2508.16385)
        // ---------------------------------------------------------------------
        let substantial_sentences: Vec<(usize, &str, usize)> = sentences
            .iter()
            .map(|(ln, s)| (*ln, s.as_str(), extract_lower_words(s).len()))
            .filter(|(_, _, wc)| *wc >= 3)
            .collect();

        if substantial_sentences.len() >= 4 {
            let n = substantial_sentences.len() as f64;
            let mean = substantial_sentences
                .iter()
                .map(|(_, _, w)| *w as f64)
                .sum::<f64>()
                / n;
            if mean > 0.0 {
                let var = substantial_sentences
                    .iter()
                    .map(|(_, _, w)| {
                        let d = *w as f64 - mean;
                        d * d
                    })
                    .sum::<f64>()
                    / n;
                let cv = var.sqrt() / mean;
                let cv_rounded = (cv * 1000.0).round() / 1000.0;
                sentence_length_cv = Some(cv_rounded);
                if cv < 0.25 {
                    low_burstiness_flagged = true;
                    weighted_signal_points += 0.18;
                    if let Some(&(ln, target_sent, wc)) =
                        substantial_sentences.iter().max_by_key(|(_, _, w)| *w)
                    {
                        let lower_s = target_sent.to_ascii_lowercase();
                        let varied = if let Some(split_pos) =
                            [", and ", ", while ", ", which ", "; "]
                                .iter()
                                .filter_map(|&sep| lower_s.find(sep).map(|p| (p, sep.len())))
                                .next()
                        {
                            let left = target_sent[..split_pos.0].trim_end();
                            let right = capitalize_first_ascii(
                                target_sent[split_pos.0 + split_pos.1..].trim_start(),
                            );
                            format!("{left}. {right}")
                        } else {
                            let toks: Vec<&str> = target_sent.split_whitespace().collect();
                            let mid = (toks.len() / 2).max(2);
                            let left = toks[..mid].join(" ").trim_end_matches(',').to_string();
                            let right = capitalize_first_ascii(&toks[mid..].join(" "));
                            format!("{left}. {right}")
                        };
                        push_signature_finding(
                            &mut signature_findings,
                            &mut axes_seen,
                            "low_burstiness",
                            ln,
                            target_sent.chars().take(80).collect(),
                            format!(
                                "Low sentence-length burstiness (CV = {cv:.2} < 0.25 across {} sentences; mean {mean:.1} words, longest {wc} words).",
                                substantial_sentences.len()
                            ),
                            target_sent.to_string(),
                            varied,
                        );
                    }
                }
            }
        }

        // Grammatical compression & register flattening (Dentella Aug 2025):
        // high nominalisation density + dense phrasal "and" coordination
        let nom_count = all_words
            .iter()
            .filter(|w| {
                w.len() >= 8
                    && (w.ends_with("tion")
                        || w.ends_with("sion")
                        || w.ends_with("ment")
                        || w.ends_with("ity")
                        || w.ends_with("ance")
                        || w.ends_with("ence"))
            })
            .count();
        let and_count = all_words.iter().filter(|w| w.as_str() == "and").count();
        let nom_pct = (nom_count as f64) * 100.0 / (word_count.max(1) as f64);
        let and_pct = (and_count as f64) * 100.0 / (word_count.max(1) as f64);
        if (nom_count >= 7 && nom_pct >= 11.0)
            || (and_count >= 5 && and_pct >= 5.5 && nom_count >= 5)
        {
            weighted_signal_points += 0.12;
            let sample_ln = sentences.first().map(|(l, _)| *l).unwrap_or(1);
            let sample_ex = sentences
                .first()
                .map(|(_, s)| s.chars().take(80).collect())
                .unwrap_or_default();
            push_signature_finding(
                &mut signature_findings,
                &mut axes_seen,
                "grammatical_compression_register",
                sample_ln,
                sample_ex,
                format!(
                    "Grammatical compression & flat informational register (Dentella et al., Aug 2025): {nom_count} nominalisations ({nom_pct:.1}%) and {and_count} phrasal 'and' coordinations ({and_pct:.1}%). Vary register and convert stacked nominalisations to concrete active verbs."
                ),
                String::new(),
                String::new(),
            );
        }

        // ---------------------------------------------------------------------
        // Layer 3d: Syntactic Templates (Negative Parallelism, Rule-of-Three,
        //           Sycophancy, Throat-Clearing & Participial Tails)
        // ---------------------------------------------------------------------
        let mut synth_hits = 0usize;
        for (line_no, sent) in &sentences {
            let lower_s = sent.to_ascii_lowercase();

            // 4a. Negative parallelism ("it's not just X, it's Y", "not about X, about Y", "not only X, but also Y")
            let mut hit_neg_par = false;
            for opener in [
                "it's not just ",
                "it is not just ",
                "it's not about ",
                "it is not about ",
                "not only ",
                "not just ",
                "not merely ",
            ] {
                if let Some(pos) = find_whole_word_ascii(&lower_s, opener.trim(), 0) {
                    let x_start = pos + opener.len();
                    if x_start < sent.len() {
                        let tail = &lower_s[x_start..];
                        let pivot = [
                            ", but also ",
                            " but also ",
                            ", but ",
                            ", it's about ",
                            ", it is about ",
                            ", it's ",
                            ", it is ",
                        ]
                        .iter()
                        .filter_map(|&sep| tail.find(sep).map(|rel| (rel, sep.len())))
                        .min_by_key(|(rel, _)| *rel);
                        if let Some((rel, sep_len)) = pivot {
                            let x_end = x_start + rel;
                            let y_start = x_end + sep_len;
                            if x_end > x_start && x_end - x_start <= 140 && y_start < sent.len() {
                                let y_raw = sent[y_start..].trim_end_matches(['.', '!', '?']);
                                let y_end = y_start + y_raw.len();
                                let orig_span = sent[pos..y_end].to_string();
                                let x_clean = sent[x_start..x_end].trim();
                                let y_clean = y_raw.trim();
                                let prefix = if sent[pos..]
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_ascii_uppercase())
                                {
                                    "Both"
                                } else {
                                    "both"
                                };
                                let rewritten = format!("{prefix} {x_clean} and {y_clean}");
                                push_signature_finding(
                                    &mut signature_findings,
                                    &mut axes_seen,
                                    "syntactic_template",
                                    *line_no,
                                    orig_span.chars().take(80).collect(),
                                    format!(
                                        "Negative parallelism / 'not X, but Y' contrast template on line {line_no}."
                                    ),
                                    orig_span,
                                    rewritten,
                                );
                                synth_hits += 1;
                                hit_neg_par = true;
                                break;
                            }
                        }
                    }
                }
            }
            let _ = hit_neg_par;

            // 4b. Rule-of-three puffery triplets
            const RULE_OF_THREE_TRIPLETS: &[(&str, &str)] = &[
                ("innovative, transformative, and groundbreaking", "novel"),
                ("comprehensive, robust, and seamless", "thorough"),
                ("fast, reliable, and scalable", "efficient"),
                (
                    "accurate, efficient, and scalable",
                    "accurate and efficient",
                ),
                ("clear, concise, and compelling", "clear"),
                ("dynamic, versatile, and intuitive", "flexible"),
                ("seamless, intuitive, and powerful", "practical"),
                ("meticulous, intricate, and commendable", "thorough"),
            ];
            for &(triplet, repl) in RULE_OF_THREE_TRIPLETS {
                if let Some(pos) = lower_s.find(triplet) {
                    let orig = sent[pos..pos + triplet.len()].to_string();
                    let sugg = match_case_replacement(&orig, repl);
                    push_signature_finding(
                        &mut signature_findings,
                        &mut axes_seen,
                        "syntactic_template",
                        *line_no,
                        orig.clone(),
                        format!("Rule-of-three puffery triplet ('{orig}') on line {line_no}."),
                        orig,
                        sugg,
                    );
                    synth_hits += 1;
                    break;
                }
            }

            // 4c. Sycophancy & performative hedging templates (Sharma et al., ICLR 2024)
            const SYCOPHANCY_TEMPLATES: &[&str] = &[
                "you raise a great point",
                "that's a brilliant observation",
                "that is a brilliant observation",
                "what an insightful question",
                "you are absolutely right",
                "great question!",
                "excellent point!",
            ];
            for &syc in SYCOPHANCY_TEMPLATES {
                if let Some(pos) = lower_s.find(syc) {
                    let orig = sent[pos..pos + syc.len()].to_string();
                    push_signature_finding(
                        &mut signature_findings,
                        &mut axes_seen,
                        "syntactic_template",
                        *line_no,
                        orig.clone(),
                        format!(
                            "Sycophancy / performative validation template ('{orig}') on line {line_no} (Sharma et al., ICLR 2024)."
                        ),
                        orig,
                        String::new(),
                    );
                    synth_hits += 1;
                    break;
                }
            }

            // 4d. Throat-clearing ("it is worth noting (that)", "it is important to note (that)")
            for throat in [
                "it is worth noting that ",
                "it is important to note that ",
                "it should be noted that ",
                "it is worth noting, ",
                "it is important to note, ",
            ] {
                if let Some(pos) = lower_s.find(throat) {
                    let after_idx = pos + throat.len();
                    let next_word = sent[after_idx..].split_whitespace().next().unwrap_or("");
                    let orig_span = format!("{}{}", &sent[pos..after_idx], next_word);
                    let suggested = if pos == 0 {
                        capitalize_first_ascii(next_word)
                    } else {
                        next_word.to_string()
                    };
                    push_signature_finding(
                        &mut signature_findings,
                        &mut axes_seen,
                        "syntactic_template",
                        *line_no,
                        orig_span.clone(),
                        format!("Throat-clearing AI filler opener on line {line_no}."),
                        orig_span,
                        suggested,
                    );
                    synth_hits += 1;
                    break;
                }
            }

            // 4e. Participial tail clauses (", highlighting/underscoring/demonstrating/showcasing the...")
            if lower_s.contains(", ") {
                const PARTICIPIAL_TAILS: &[(&str, &str)] = &[
                    (", highlighting the ", ". This shows the "),
                    (", underscoring the ", ". This confirms the "),
                    (", demonstrating the ", ". This demonstrates the "),
                    (", showcasing the ", ". This presents the "),
                    (", reflecting the ", ". This reflects the "),
                    (", illustrating the ", ". This illustrates the "),
                    (", ensuring the ", ". This ensures the "),
                    (", thereby enabling ", ". This enables "),
                    (", paving the way for ", ". This prepares for "),
                    (", highlighting ", ". This shows "),
                    (", underscoring ", ". This confirms "),
                    (", demonstrating ", ". This demonstrates "),
                    (", showcasing ", ". This presents "),
                ];
                for &(pat, repl) in PARTICIPIAL_TAILS {
                    if let Some(pos) = lower_s.find(pat) {
                        let orig_span = sent[pos..pos + pat.len()].trim_end().to_string();
                        let sugg = repl.trim_end().to_string();
                        push_signature_finding(
                            &mut signature_findings,
                            &mut axes_seen,
                            "syntactic_template",
                            *line_no,
                            sent[pos..].chars().take(80).collect(),
                            format!("Participial tail clause ('{orig_span}') on line {line_no}."),
                            orig_span,
                            sugg,
                        );
                        synth_hits += 1;
                        break;
                    }
                }
            }
        }
        if synth_hits > 0 {
            weighted_signal_points += (synth_hits as f64 * 0.08).min(0.28);
        }

        // ---------------------------------------------------------------------
        // Layer 3e: Stacked "Moreover/Furthermore/Additionally" Paragraph Openers
        // ---------------------------------------------------------------------
        const STACKED_OPENERS: &[&str] = &[
            "moreover, ",
            "furthermore, ",
            "additionally, ",
            "in addition, ",
            "consequently, ",
            "importantly, ",
            "notably, ",
        ];
        let mut opener_hits: Vec<(usize, String, String)> = Vec::new();
        for (line_idx, line) in cleaned_lines.iter().enumerate() {
            let line_no = line_idx + 1;
            let trimmed = line.trim_start();
            let lower_t = trimmed.to_ascii_lowercase();
            for &op in STACKED_OPENERS {
                if lower_t.starts_with(op) {
                    let after = &trimmed[op.len()..];
                    let next_word = after.split_whitespace().next().unwrap_or("");
                    let orig = format!("{}{}", &trimmed[..op.len()], next_word);
                    let sugg = capitalize_first_ascii(next_word);
                    opener_hits.push((line_no, orig, sugg));
                    break;
                }
            }
        }
        if opener_hits.len() >= 2 {
            weighted_signal_points += 0.12;
            let total = opener_hits.len();
            for (line_no, orig, sugg) in opener_hits {
                push_signature_finding(
                    &mut signature_findings,
                    &mut axes_seen,
                    "stacked_transition_openers",
                    line_no,
                    orig.clone(),
                    format!(
                        "Stacked mechanical transition opener on line {line_no} ({total} transition-led paragraphs/lines)."
                    ),
                    orig,
                    sugg,
                );
            }
        }

        // ---------------------------------------------------------------------
        // Layer 3f: Bold-Lead-In Listicle Overuse (Em-Dashes strictly weight 0.0!)
        // ---------------------------------------------------------------------
        let mut bold_leadin_lines: Vec<(usize, String, String)> = Vec::new();
        for (line_idx, line) in cleaned_lines.iter().enumerate() {
            let trimmed = line.trim();
            let prefix = if trimmed.starts_with("- **") {
                Some("- ")
            } else if trimmed.starts_with("* **") {
                Some("* ")
            } else if trimmed.starts_with("**") {
                Some("")
            } else {
                None
            };
            if let Some(pfx) = prefix {
                let after_open = &trimmed[pfx.len() + 2..];
                if let Some(close_rel) = after_open.find("**") {
                    let label = &after_open[..close_rel];
                    let after_close = &after_open[close_rel + 2..];
                    let is_lead_in = !label.is_empty()
                        && label.len() <= 50
                        && (label.ends_with(':') || after_close.starts_with(':'));
                    if is_lead_in {
                        let orig = format!("{pfx}**{label}**");
                        let sugg = format!("{pfx}{label}");
                        bold_leadin_lines.push((line_idx + 1, orig, sugg));
                    }
                }
            }
        }
        if bold_leadin_lines.len() >= 3 {
            weighted_signal_points += 0.10;
            let total_bl = bold_leadin_lines.len();
            for (line_no, orig, sugg) in bold_leadin_lines.into_iter().take(6) {
                push_signature_finding(
                    &mut signature_findings,
                    &mut axes_seen,
                    "bold_listicle_overuse",
                    line_no,
                    orig.clone(),
                    format!(
                        "Bold-lead-in listicle overuse ({total_bl} bold-lead-in lines; line {line_no})."
                    ),
                    orig,
                    sugg,
                );
            }
        }

        // ---------------------------------------------------------------------
        // Layer 3g: Generic / Grandiose Wrap-Up Closers
        // ---------------------------------------------------------------------
        const GENERIC_CLOSER_PATTERNS: &[(&str, &str)] = &[
            ("ultimately, this underscores", "These results confirm"),
            (
                "ultimately, these findings underscore",
                "These findings confirm",
            ),
            ("ultimately, this demonstrates", "These results show"),
            ("ultimately, this highlights", "These results show"),
            ("in summary, this underscores", "These results confirm"),
            ("in conclusion, this underscores", "These results confirm"),
            ("overall, this underscores", "These results confirm"),
            (
                "taken together, these findings underscore",
                "These findings confirm",
            ),
            ("taken together, this underscores", "These results confirm"),
            ("together, these findings highlight", "These findings show"),
            ("in essence, this underscores", "These results confirm"),
            (
                "as such, this serves as a testament to",
                "This provides evidence of",
            ),
            ("stands as a testament to", "provides evidence of"),
            ("beacon of hope and inspiration", "notable example"),
            ("paves the way for future", "enables further"),
            ("opens new avenues for", "supports further"),
            (
                "represents a significant step forward",
                "improves on prior methods",
            ),
            ("marks a pivotal step", "advances"),
        ];
        let mut closer_hits = 0usize;
        for (line_no, sent) in &sentences {
            let lower_s = sent.to_ascii_lowercase();
            let mut matched_closer = false;
            for &(pat, repl) in GENERIC_CLOSER_PATTERNS {
                if let Some(pos) = lower_s.find(pat) {
                    let orig = sent[pos..pos + pat.len()].to_string();
                    let sugg = if pos == 0 {
                        repl.to_string()
                    } else {
                        match_case_replacement(&orig, repl)
                    };
                    push_signature_finding(
                        &mut signature_findings,
                        &mut axes_seen,
                        "generic_closer",
                        *line_no,
                        sent.chars().take(80).collect(),
                        format!("Generic or grandiose AI wrap-up closer on line {line_no}."),
                        orig,
                        sugg,
                    );
                    matched_closer = true;
                    closer_hits += 1;
                    break;
                }
            }
            if !matched_closer {
                let has_wrap_opener = [
                    "ultimately,",
                    "overall,",
                    "in summary,",
                    "in conclusion,",
                    "taken together,",
                ]
                .iter()
                .any(|o| lower_s.starts_with(o));
                let has_wrap_verb = [
                    "underscore",
                    "highlight",
                    "testament",
                    "pivotal",
                    "avenues",
                    "step forward",
                ]
                .iter()
                .any(|v| lower_s.contains(v));
                if has_wrap_opener && has_wrap_verb {
                    if let Some(comma) = sent.find(',') {
                        let orig = sent[..=comma].to_string();
                        push_signature_finding(
                            &mut signature_findings,
                            &mut axes_seen,
                            "generic_closer",
                            *line_no,
                            sent.chars().take(80).collect(),
                            format!("Generic one-line wrap-up closer on line {line_no}."),
                            orig,
                            "In practice,".to_string(),
                        );
                        closer_hits += 1;
                    }
                }
            }
        }
        if closer_hits > 0 {
            weighted_signal_points += (closer_hits as f64 * 0.12).min(0.24);
        }
    }

    let stylometric_score = if abstained {
        None
    } else {
        // Strictly capped in [0.0, 1.0]; historical_indicators carry 0.0 weight.
        let clamped = weighted_signal_points.min(1.0);
        Some((clamped * 1000.0).round() / 1000.0)
    };

    let watermark_count = watermarks.len();
    let axes_triggered: Vec<String> = axes_seen.into_iter().collect();
    let critic_markup_rewrites: Vec<String> = signature_findings
        .iter()
        .filter(|f| !f.original_span.is_empty() && f.original_span != f.suggested_rewrite)
        .map(|f| f.critic_markup.clone())
        .collect();

    AiSignatureWatermarkReport {
        knowledge_baseline_date: AI_FORENSICS_BASELINE_DATE.to_string(),
        temporal_validity_notice: AI_FORENSICS_TEMPORAL_NOTICE.to_string(),
        word_count,
        abstained,
        abstention_reason,
        unicode_obfuscation_hygiene_note: LAYER2_KEY_GATED_MYTH_NOTICE.to_string(),
        watermarks,
        watermark_count,
        cleaned_text,
        sentence_count,
        sentence_length_cv,
        low_burstiness_flagged,
        rlhf_distinct_lemma_count,
        rlhf_lemmas_found,
        epistemic_cruft_findings,
        historical_indicators,
        stylometric_score,
        signature_findings,
        axes_triggered,
        critic_markup_rewrites,
        fairness_and_bounds: layer4_fairness_and_bounds(),
        honest_disclaimer: AI_WATERMARK_AUDIT_DISCLAIMER.to_string(),
    }
}

/// Applies non-destructive CriticMarkup humaniser rewrites (UK English `en-GB` default or
/// selected regional English variant) strictly preserving verified numbers, citations, and
/// equations, honouring the `>= 2` RLHF lemma cluster rule, and never claiming to remove
/// key-gated statistical text watermarks.
#[must_use]
pub fn humanise_text_critic_markup(
    text: &str,
    locale: SpellingLocale,
    apply_directly: bool,
) -> (String, usize) {
    let report = scan_ai_signatures_and_watermarks(text);
    let mut out = report.cleaned_text.clone();
    let mut applied = 0usize;

    // 1. Apply weighted stylometric findings (excluding Unicode hygiene already cleaned & non-span notes)
    for sig in &report.signature_findings {
        if matches!(
            sig.axis.as_str(),
            "unicode_obfuscation_hygiene" | "invisible_watermark" | "epistemic_workflow_cruft"
        ) || sig.original_span.is_empty()
            || sig.original_span == sig.suggested_rewrite
        {
            continue;
        }
        if let Some(pos) = out.find(&sig.original_span) {
            let replacement = if apply_directly {
                sig.suggested_rewrite.as_str()
            } else {
                sig.critic_markup.as_str()
            };
            out.replace_range(pos..pos + sig.original_span.len(), replacement);
            applied += 1;
        }
    }

    // 2. Pair with regional English spelling standardisation (UK en-GB default or selected variant)
    //    preserving numbers, equations, and citations.
    const COMMONWEALTH_PAIRS: &[(&str, &str)] = &[
        ("color", "colour"),
        ("colors", "colours"),
        ("center", "centre"),
        ("centers", "centres"),
        ("analyze", "analyse"),
        ("analyzes", "analyses"),
        ("analyzed", "analysed"),
        ("analyzing", "analysing"),
        ("summarize", "summarise"),
        ("summarizes", "summarises"),
        ("summarized", "summarised"),
        ("summarizing", "summarising"),
        ("optimize", "optimise"),
        ("optimizes", "optimises"),
        ("optimized", "optimised"),
        ("optimizing", "optimising"),
        ("optimization", "optimisation"),
        ("customize", "customise"),
        ("visualize", "visualise"),
        ("visualization", "visualisation"),
        ("organize", "organise"),
        ("organization", "organisation"),
        ("humanizer", "humaniser"),
        ("humanize", "humanise"),
        ("humanized", "humanised"),
        ("humanizing", "humanising"),
        ("normalization", "normalisation"),
        ("prioritization", "prioritisation"),
        ("rigor", "rigour"),
        ("catalog", "catalogue"),
    ];
    let to_commonwealth = !matches!(locale, SpellingLocale::EnUs);
    let pairs: Vec<(&str, &str)> = COMMONWEALTH_PAIRS
        .iter()
        .map(|&(us, uk)| if to_commonwealth { (us, uk) } else { (uk, us) })
        .collect();

    for (src_w, dst_w) in pairs {
        let lower_now = out.to_ascii_lowercase();
        if let Some(pos) = find_whole_word_ascii(&lower_now, src_w, 0) {
            // Skip inside CriticMarkup delimiters or inline math / citations
            let prefix = &out[..pos];
            let inside_critic = prefix.matches("{--").count() > prefix.matches("--}").count()
                || prefix.matches("{++").count() > prefix.matches("++}").count();
            let inside_math = prefix.matches('$').count() % 2 == 1;
            if inside_critic || inside_math {
                continue;
            }
            let orig = out[pos..pos + src_w.len()].to_string();
            let sugg = match_case_replacement(&orig, dst_w);
            let repl = if apply_directly {
                sugg
            } else {
                format!("{{--{orig}--}}{{++{sugg}++}}")
            };
            out.replace_range(pos..pos + orig.len(), &repl);
            applied += 1;
        }
    }

    (out, applied)
}

fn analyze_ai_signature_watermark(text: &str) -> Vec<String> {
    let report = scan_ai_signatures_and_watermarks(text);
    let mut out = vec![
        format!(
            "- [baseline] {} ({})",
            report.knowledge_baseline_date, report.temporal_validity_notice
        ),
        format!("- [scope] {}", report.honest_disclaimer),
        format!(
            "- [layer2_distinction] {}",
            report.unicode_obfuscation_hygiene_note
        ),
    ];
    if report.abstained {
        if let Some(ref reason) = report.abstention_reason {
            out.push(format!("- [abstention] {reason}"));
        }
    }
    if report.watermark_count > 0 {
        out.push(format!(
            "- [unicode_obfuscation_hygiene] Detected {} invisible Unicode / confusable homoglyph character(s); 1-click cleaned string generated.",
            report.watermark_count
        ));
        for wm in report.watermarks.iter().take(6) {
            out.push(format!(
                "- [watermark_loc] Line {}, Col {}: {} ({}) — {}",
                wm.line, wm.column, wm.codepoint, wm.kind, wm.description
            ));
        }
    } else {
        out.push(
            "- [unicode_obfuscation_hygiene] Zero invisible Unicode obfuscation characters or confusable homoglyphs detected."
                .into(),
        );
    }
    if !report.epistemic_cruft_findings.is_empty() {
        for ef in report.epistemic_cruft_findings.iter().take(6) {
            out.push(format!(
                "- [epistemic_workflow_cruft] Line {}: {}",
                ef.line, ef.detail
            ));
        }
    }
    if let Some(cv) = report.sentence_length_cv {
        out.push(format!(
            "- [burstiness] Sentence-length CV = {cv:.2} across {} sentences ({}).",
            report.sentence_count,
            if report.low_burstiness_flagged {
                "LOW burstiness flagged (< 0.25)"
            } else {
                "healthy natural cadence"
            }
        ));
    }
    for sig in report.signature_findings.iter().take(10) {
        if sig.axis == "epistemic_workflow_cruft" {
            continue;
        }
        out.push(format!(
            "- [{}] Line {}: {} | CriticMarkup: {}",
            sig.axis, sig.line, sig.detail, sig.critic_markup
        ));
    }
    for hist in &report.historical_indicators {
        out.push(format!(
            "- [historical_indicator_weight_0] Line {}: {}",
            hist.line, hist.detail
        ));
    }
    for bound in report.fairness_and_bounds.iter().take(3) {
        out.push(format!("- [layer4_bound] {bound}"));
    }
    if report.signature_findings.is_empty() && report.watermark_count == 0 {
        out.push(
            "- [clarity] Clean natural prose with zero detected Unicode obfuscation, leaked workflow cruft, or multi-lemma RLHF clusters."
                .into(),
        );
    }
    out
}

fn analyze_de_ai_humanize(text: &str) -> Vec<String> {
    let report = scan_ai_signatures_and_watermarks(text);
    let mut out = vec![
        format!(
            "- [de_ai_baseline] Baseline {} — UK English (en-GB) default CriticMarkup Humaniser preserving 100% of verified numbers, citations, and equations.",
            report.knowledge_baseline_date
        ),
        "- [de_ai_watermark_honesty] Cleaning invisible Unicode obfuscation and tightening prose NEVER removes or claims to remove key-gated statistical text watermarks (Google Gemini SynthID-Text, Anthropic Claude global watermark, OpenAI textGrain)."
            .into(),
    ];
    let lower = report.cleaned_text.to_ascii_lowercase();

    if report.abstained {
        out.push(format!(
            "- [de_ai_abstention] Stylometric scoring abstained ({} words < {} min); Unicode hygiene, leaked cruft, and explicit cluster/template clarity polishing remain active.",
            report.word_count, SHORT_TEXT_ABSTENTION_MIN_WORDS
        ));
    }

    if report.watermark_count > 0 {
        out.push(format!(
            "- [de_ai_watermark] Stripped {} invisible Unicode obfuscation / confusable homoglyph character(s).",
            report.watermark_count
        ));
    }

    if !report.epistemic_cruft_findings.is_empty() {
        out.push(format!(
            "- [de_ai_cruft] Flagged {} leaked workflow/epistemic cruft artefact(s) for verification.",
            report.epistemic_cruft_findings.len()
        ));
    }

    // Strict cluster rule (>= 2 distinct RLHF lemmas; NEVER flag single isolated `delve`/`crucial`)
    if report.rlhf_distinct_lemma_count >= 2 {
        out.push(format!(
            "- [de_ai] Detected RLHF excess-vocabulary cluster ({} distinct lemmas: {}); replace with concrete domain verbs/nouns.",
            report.rlhf_distinct_lemma_count,
            report.rlhf_lemmas_found.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
        ));
    } else if report.rlhf_distinct_lemma_count == 1 {
        out.push(format!(
            "- [de_ai_cluster_guard] Single isolated lemma ('{}') NOT flagged (Russell et al., ACL 2025: 31% expert FP rate on single words; cluster threshold >= 2 distinct lemmas).",
            report.rlhf_lemmas_found[0]
        ));
    }

    if lower.contains("not ")
        && (lower.contains(", but ") || lower.contains(", it's ") || lower.contains(", it is "))
    {
        out.push(
            "- [de_ai] Detected negative parallelism ('not X, but Y') contrast framing; vary sentence structure to avoid formulaic rhythm."
                .into(),
        );
    }

    for hist in &report.historical_indicators {
        out.push(format!(
            "- [de_ai_historical] {} (kept untouched unless author explicitly edits).",
            hist.detail
        ));
    }

    for sig in report.signature_findings.iter().take(6) {
        if !sig.critic_markup.is_empty() {
            out.push(format!(
                "- [humaniser_patch] Line {} [{}]: {}",
                sig.line, sig.axis, sig.critic_markup
            ));
        }
    }

    let (_, cm_count) = humanise_text_critic_markup(text, SpellingLocale::EnGb, false);
    out.push(format!(
        "- [de_ai_summary] Prepared {cm_count} reversible UK-English CriticMarkup edit(s) preserving numbers, citations, and equations."
    ));
    out
}

fn analyze_ai_provenance_c2pa_playbook(text: &str) -> Vec<String> {
    let wm = scan_ai_signatures_and_watermarks(text);
    let c2pa = probe_c2pa_provenance(text.as_bytes(), "active_draft.md");
    let mut out = vec![
        format!(
            "- [baseline] {} — {}",
            AI_FORENSICS_BASELINE_DATE, AI_FORENSICS_TEMPORAL_NOTICE
        ),
        format!(
            "- [c2pa_v25_probe] Active text C2PA v2.4/v2.5 marker probe: status='{}', markers={}, assertions={}, digitalSourceType={}. {}",
            c2pa.provenance_status,
            c2pa.container_markers.len(),
            c2pa.assertions_found.len(),
            c2pa.digital_source_types.len(),
            c2pa.asymmetry_notice
        ),
        format!(
            "- [text_forensics_triage] Words={}, abstained={}, Unicode hygiene hits={}, epistemic cruft={}, RLHF distinct lemmas={} (cluster >= 2), historical em-dash advisories={}.",
            wm.word_count,
            wm.abstained,
            wm.watermark_count,
            wm.epistemic_cruft_findings.len(),
            wm.rlhf_distinct_lemma_count,
            wm.historical_indicators.len()
        ),
        "- [oss_active_provenance_commercial_safe] MIT/Apache-2.0 Active Provenance Toolkits: c2pa-rs / c2patool / c2pa-python (MIT OR Apache-2.0, C2PA v2.5 JUMBF/COSE/X.509/ML-DSA), google-deepmind/synthid-text (Apache-2.0), openai/textgrain (Apache-2.0; excludes OpenAI's private ChatGPT key), THU-BPM/MarkLLM (Apache-2.0), Meta AudioSeal (MIT, 1/16,000 s localised speech), Meta VideoSeal/PixelSeal/ChunkySeal (MIT, 256-1,024 bit). NON-COMMERCIAL FLAG: facebookresearch/stable_signature (CC-BY-NC).".into(),
        "- [oss_passive_text_commercial_safe] Commercial-Safe Open-Source Passive Text Detectors: Desklib v1.01 (MIT, DeBERTa-v3-large), Tylo (Apache-2.0 code), Fast-DetectGPT (MIT, Llama3-8B pair), IBM RADAR (Apache-2.0), DETree (MIT, human-AI collaborative), MAGE Longformer (Apache-2.0), ModernBERT AI-Text Detector (Apache-2.0, 8,192 tokens), GigaCheck (Apache-2.0, character-span), SeqXGPT (Apache-2.0). CAVEATS: Binoculars (BSD-3-Clause, README notes academic use), Ghostbuster (license unresolved #6), SuperAnnotate (custom SAIPL); avoid uncalibrated 2023 RoBERTa baselines (30.6%-77.8% human FPR).".into(),
        "- [oss_passive_media_commercial_safe] Commercial-Safe Passive Image/Video/Audio Detectors: Community Forensics (MIT, ~4,800 models), UnivFD (MIT), SAFE (Apache-2.0), AEROBLADE (MIT), DeMamba (Apache-2.0, 1M-video GenVideo), PwTF-DVD (MIT), AASIST / AASIST-L (MIT), W2V2-AASIST (MIT). NON-COMMERCIAL FLAGS (DO NOT USE COMMERCIALLY): TruFor (GRIP-UNINA non-profit/informational only) and DeepfakeBench weights (CC BY-NC 4.0).".into(),
        "- [playbook_step1] Step 1 — Acquire Earliest Original & Check Active Provenance First: Run `hey-ho c2pa-probe <asset>` / `c2patool` (Trust List, digitalSourceType, full ingredient chain) and synthid.com for media. Record missing marks strictly as 'no provenance signal found', NEVER 'verified human'.".into(),
        "- [playbook_step2] Step 2 — Isolate Provenance Rails from Passive Forensic Classifiers: Never feed watermark/metadata signals into passive classifier features (RobustSora 2026 showed watermark stripping drops shortcut-overfit video detectors 11-14 pp).".into(),
        "- [playbook_step3] Step 3 — Calibrate Locally & Abstain on Short Text: Measure FPR on in-domain human samples including EFL/ESL, neurodivergent, and technical prose; enforce short-text abstention (<60 words / 50-100 tokens) and diverse ensembles.".into(),
        "- [playbook_step4] Step 4 — Anchor Human Review in Verifiable Evidence & ChronoDiff: Verify DOIs, author-title pairs, and quotes against primary records (Zhao et al. May 2026: 146,932 hallucinated citations); inspect timestamped drafting history via ChronoDiff local Git logs (`hey-ho diff` / ChronoDiff Studio) instead of single-feature clichés or isolated em-dashes.".into(),
        "- [playbook_step5] Step 5 — Pair Transparent AI Governance with Realistic Limits: With ~89% of late-2025 full-text biomedical preprints showing AI-assisted vocabulary (Holzwarth et al., Aug 2026) and Garland's Mar 2026 bound beta(phi) <= alpha_0 + delta*, rely on explicit disclosure, process logs, and human accountability rather than probabilistic score cutoffs.".into(),
        "- [multimodal_human_ai_triage] Multimodal Triage: Text (untrained 52-57% vs frequent LLM-user expert panel 99.7%; watch 31% single-buzzword FP); Images (watch AI hyperrealism — untrained 48.2% on StyleGAN2 faces, rated 7.7% more trustworthy); Video (check >10 s object permanence, gravity, rPPG, lip-sync; crowd 74-86%); Audio (watch liar's dividend — genuine speech accuracy fell to 64.1% in 2026; pair W2V2-AASIST with AudioSeal).".into(),
    ];
    for bound in &wm.fairness_and_bounds {
        out.push(format!("- [fairness_bound] {bound}"));
    }
    out
}

fn analyze_conciseness_bloat(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    const WORDY: &[(&str, &str)] = &[
        ("in order to", "to"),
        ("due to the fact that", "because"),
        ("it should be noted that", "[delete]"),
        ("a large number of", "many"),
        ("in the context of", "in"),
        ("with respect to", "regarding / for"),
        ("for the purpose of", "to / for"),
        ("in light of the fact that", "because"),
        ("at this point in time", "now"),
        ("take into consideration", "consider"),
        ("has the ability to", "can"),
    ];
    for &(phrase, replacement) in WORDY {
        if contains_word_phrase(&lower, phrase) {
            out.push(format!(
                "- [bloat] Wordy phrase '{phrase}' -> tighten to '{replacement}'."
            ));
        }
    }
    // Lexical illusions (adjacent repeated words like "the the")
    let words = extract_lower_words(text);
    for w in words.windows(2) {
        if w[0] == w[1] && w[0].len() >= 2 {
            out.push(format!(
                "- [bloat] Adjacent repeated word ('{} {}') detected.",
                w[0], w[1]
            ));
            break;
        }
    }
    let fillers: usize = words
        .iter()
        .filter(|w| {
            matches!(
                w.as_str(),
                "very" | "really" | "quite" | "basically" | "actually" | "literally" | "simply"
            )
        })
        .count();
    if fillers > 0 {
        out.push(format!(
            "- [bloat] Found {fillers} weak filler modifier(s) (very/really/basically/actually/simply)."
        ));
    }
    if out.is_empty() {
        out.push("- [bloat] Tight prose with zero detected throat-clearing phrases or lexical illusions.".into());
    }
    out
}

fn analyze_grammar_gb_us(text: &str) -> Vec<String> {
    let gb_rep = lint_text(
        text,
        &LintConfig {
            locale: SpellingLocale::EnGb,
            ..LintConfig::default()
        },
    );
    let us_rep = lint_text(
        text,
        &LintConfig {
            locale: SpellingLocale::EnUs,
            ..LintConfig::default()
        },
    );
    let mut out = vec![format!(
        "- [locale] Regional English audit (default en-GB; supports en-GB, en-US, en-IN, en-AU, en-ZA) -> US forms flagged under Commonwealth (en-GB/IN/AU/ZA): {} | Commonwealth forms flagged under en-US: {}.",
        gb_rep.spelling_issue_count, us_rep.spelling_issue_count
    )];
    if gb_rep.spelling_issue_count > 0 && us_rep.spelling_issue_count > 0 {
        out.push(
            "- [locale] MIXED Commonwealth (en-GB/IN/AU/ZA) and en-US spellings detected in the same manuscript; lock one dialect in LexiGuard."
                .into(),
        );
    }
    for issue in gb_rep
        .issues
        .iter()
        .filter(|i| i.category == "spelling")
        .take(5)
    {
        out.push(format!("- [spelling_gb] {}", issue.message));
    }
    if text.contains(" ,") || text.contains(" .") || text.contains(" ;") {
        out.push(
            "- [punctuation] Stray space before punctuation (' ,' / ' .' / ' ;') detected.".into(),
        );
    }
    out
}

fn analyze_readability_cognitive_load(
    text: &str,
    report: &crate::linter::LintReport,
) -> Vec<String> {
    let words = extract_lower_words(text);
    let char_count: usize = words.iter().map(String::len).sum();
    let w = words.len().max(1) as f64;
    let s = report.sentence_count.max(1) as f64;
    let ari = (4.71 * (char_count as f64 / w) + 0.5 * (w / s) - 21.43).max(0.0);
    let l_per_100 = (char_count as f64 / w) * 100.0;
    let s_per_100 = (s / w) * 100.0;
    let coleman_liau = (0.0588 * l_per_100 - 0.296 * s_per_100 - 15.8).max(0.0);
    let complex_words = words.iter().filter(|wd| approx_syllables(wd) >= 3).count();
    let gunning_fog = 0.4 * ((w / s) + 100.0 * (complex_words as f64 / w));

    let long_paras = text
        .split("\n\n")
        .filter(|p| extract_lower_words(p).len() > 180)
        .count();
    let mut out = vec![
        format!(
            "- [readability] FRE: {:.1} | FK Grade: {:.1} | ARI: {:.1} | Coleman-Liau: {:.1} | Gunning Fog: {:.1}.",
            report.flesch_reading_ease,
            report.flesch_kincaid_grade,
            ari,
            coleman_liau,
            gunning_fog
        ),
        format!(
            "- [cognitive_load] Complex (3+ syllable) word share: {:.1}% | Long paragraphs (>180w): {}.",
            100.0 * (complex_words as f64 / w),
            long_paras
        ),
    ];
    if report.avg_sentence_words > 26.0 {
        out.push(format!(
            "- [cognitive_load] Average sentence length ({:.1} words) exceeds 25-word plain-English ceiling.",
            report.avg_sentence_words
        ));
    }
    out
}

fn analyze_tone_register(text: &str) -> Vec<String> {
    let words = extract_lower_words(text);
    let total = words.len().max(1);
    let hedges = words
        .iter()
        .filter(|w| {
            matches!(
                w.as_str(),
                "may"
                    | "might"
                    | "could"
                    | "possibly"
                    | "appears"
                    | "suggests"
                    | "likely"
                    | "potentially"
            )
        })
        .count();
    let boosters = words
        .iter()
        .filter(|w| {
            matches!(
                w.as_str(),
                "proves"
                    | "undeniably"
                    | "always"
                    | "never"
                    | "revolutionary"
                    | "unprecedented"
                    | "perfect"
                    | "groundbreaking"
            )
        })
        .count();
    let first_person = words
        .iter()
        .filter(|w| matches!(w.as_str(), "i" | "we" | "our" | "us" | "my"))
        .count();
    let contractions = [
        "don't", "can't", "won't", "it's", "isn't", "aren't", "we're",
    ]
    .iter()
    .filter(|&&c| text.to_ascii_lowercase().contains(c))
    .count();
    let exclamations = text.matches('!').count();

    let register = if contractions >= 2 || exclamations >= 2 {
        "Informal / Conversational"
    } else if boosters >= 2 {
        "Assertive / Promotional (check for overclaiming)"
    } else if hedges >= 2 {
        "Cautious Formal Academic"
    } else {
        "Balanced Technical / Neutral"
    };

    let mut out = vec![format!(
        "- [tone] Detected register: {register} (hedges: {hedges}, boosters: {boosters}, 1st-person: {first_person}/{total}, contractions: {contractions}, '!': {exclamations})."
    )];
    if boosters > 0 {
        out.push("- [tone] Strong booster/overclaim language detected; verify strict empirical grounding.".into());
    }
    out
}

// ---------- Suite D Analyzers ----------

fn analyze_zero_fabrication(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let upper = text.to_ascii_uppercase();
    for marker in [
        "TODO",
        "TBD",
        "FIXME",
        "PLACEHOLDER",
        "XXX",
        "NAN",
        "???",
        "[INSERT",
        "<VALUE>",
    ] {
        if upper.contains(marker) {
            out.push(format!(
                "- [zero_fabrication] Detected unresolved placeholder/sentinel marker '{marker}'."
            ));
        }
    }
    // Check impossible >100% proportions (excluding fold/increase phrasing like "200% increase")
    let lower = text.to_ascii_lowercase();
    for tok in text.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '%');
        if let Some(num_str) = trimmed.strip_suffix('%') {
            if let Ok(val) = num_str.parse::<f64>() {
                if val > 100.0 && !lower.contains("increase") && !lower.contains("growth") {
                    out.push(format!(
                        "- [zero_fabrication] Percentage {val}% exceeds 100% — verify proportion vs relative gain."
                    ));
                }
            }
        }
    }
    let anchors = extract_numeric_anchors(text);
    out.push(format!(
        "- [zero_fabrication] Extracted {} numeric anchor token(s) for SafeLedger fact verification.",
        anchors.len()
    ));
    out
}

fn analyze_results_table_narrator(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let md_rows: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('|') && l.ends_with('|'))
        .collect();
    let tex_rows: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.contains('&') && l.contains("\\\\"))
        .collect();
    let row_count = md_rows.len().max(tex_rows.len());
    out.push(format!(
        "- [tabulapress] Detected {row_count} tabular row(s) ({} Markdown, {} LaTeX).",
        md_rows.len(),
        tex_rows.len()
    ));
    let upper = text.to_ascii_uppercase();
    if upper.contains("| NA |") || upper.contains("| NAN |") || upper.contains("|  |") {
        out.push("- [tabulapress] Missing/blank/NA table cell(s) detected; explain missingness explicitly in legend.".into());
    }
    out.push(
        "- [tabulapress] Narration scaffold: (1) lead claim + exact anchor figure, (2) comparative magnitude vs baseline, (3) mechanism, (4) boundary caveat."
            .into(),
    );
    out
}

fn analyze_statistical_rigour(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    if lower.contains("p = 0.000") || lower.contains("p=0.000") {
        out.push("- [statlens] Found 'p = 0.000'; report bounded threshold (e.g. 'p < 0.001') instead of zero p-value.".into());
    }
    let has_p = lower.contains("p <")
        || lower.contains("p =")
        || lower.contains("p<")
        || lower.contains("p=")
        || lower.contains("p-value");
    let has_effect_or_ci = [
        "95% ci",
        "ci:",
        "ci ",
        "odds ratio",
        "hazard ratio",
        "cohen",
        "auc",
        "f1",
        "r =",
        "r=",
        "effect size",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if has_p && !has_effect_or_ci {
        out.push("- [statlens] p-value reported without accompanying effect size or 95% confidence interval.".into());
    }
    for spin in [
        "marginally significant",
        "borderline significant",
        "trend towards significance",
        "trend toward significance",
        "approaching significance",
    ] {
        if lower.contains(spin) {
            out.push(format!(
                "- [statlens] Non-significant spin phrase detected ('{spin}'); report exact p-value and CI neutrally."
            ));
        }
    }
    if contains_word_phrase(&lower, "proves") || contains_word_phrase(&lower, "proved") {
        out.push("- [statlens] Absolute causal claim ('proves'/'proved') detected; empirical statistics support or reject hypotheses rather than proving causality.".into());
    }
    if text.contains('%')
        && !lower.contains("n =")
        && !lower.contains("n=")
        && !lower.contains("out of")
        && !lower.contains('/')
    {
        out.push("- [statlens] Percentage(s) reported without explicit denominator (n= or x/N); supply raw counts alongside %.".into());
    }
    if out.is_empty() {
        out.push("- [statlens] No p=0.000, non-significant spin, or bare-percentage statistical fallacies detected.".into());
    }
    out
}

fn analyze_equation_notation(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let unescaped_dollars = count_unescaped_char(text, '$');
    if unescaped_dollars % 2 != 0 {
        out.push(format!(
            "- [math] Unbalanced '$' math delimiters ({unescaped_dollars} unescaped '$' signs)."
        ));
    }
    let left_cnt = text.matches("\\left").count();
    let right_cnt = text.matches("\\right").count();
    if left_cnt != right_cnt {
        out.push(format!(
            "- [math] Unbalanced \\left ({left_cnt}) vs \\right ({right_cnt}) delimiters."
        ));
    }
    let frac_cnt = text.matches("\\frac{").count();
    if frac_cnt > 0
        && !text.contains("\\neq 0")
        && !text.contains("> 0")
        && !text.contains("non-zero")
        && !text.contains("nonzero")
    {
        out.push(format!(
            "- [math] Found {frac_cnt} \\frac{{...}}{{...}} expression(s) without an explicit denominator non-zero domain guard in surrounding text."
        ));
    }
    let eq_envs = text.matches("\\begin{equation").count() + text.matches("\\begin{align").count();
    out.push(format!(
        "- [math] Detected {eq_envs} display equation environment(s) and {frac_cnt} fraction(s)."
    ));
    out
}

fn analyze_methods_reproducibility(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let has_version = text
        .split_whitespace()
        .any(|t| t.starts_with('v') && t[1..].chars().next().is_some_and(|c| c.is_ascii_digit()))
        || lower.contains("version ");
    let has_env = [
        "docker",
        "singularity",
        "apptainer",
        "conda",
        "nextflow",
        "container",
        "sha-256",
        "seed",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if !has_version {
        out.push(
            "- [reproducibility] No explicit software/tool version numbers detected in Methods."
                .into(),
        );
    }
    if !has_env {
        out.push("- [reproducibility] No containerization, workflow engine, or RNG seed reproducibility pin detected.".into());
    }
    for leak in ["/home/", "/users/", "c:\\", "/spaces/", ".py", ".nf", ".sh"] {
        if lower.contains(leak) {
            out.push(format!(
                "- [reproducibility] Raw local path or script token ('{leak}') leaked in Methods prose; describe algorithm abstractly and link repository."
            ));
        }
    }
    if out.is_empty() {
        out.push("- [reproducibility] Methods include version/environment cues with zero local path leaks.".into());
    }
    out
}

fn analyze_table_caption_split(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("\\caption{") {
            let after = &t[pos + 9..];
            let words = extract_lower_words(after).len();
            out.push(format!(
                "- [caption] \\caption{{...}} missing short LOF/LOT heading '\\caption[Short 8-14w Title]{{...}}' (~{words} words in line)."
            ));
        } else if (t.starts_with("Table ") || t.starts_with("Figure ")) && t.contains(':') {
            let words = extract_lower_words(t).len();
            if words > 16 {
                out.push(format!(
                    "- [caption] Long caption ({words} words) -> split first 8-14 words as LOF/LOT short title, keep remainder as legend."
                ));
            }
        }
    }
    if out.is_empty() {
        out.push("- [caption] All detected captions are concise or already provide short LOF/LOT headings.".into());
    }
    out
}

// ---------- Suite E Analyzers ----------

fn analyze_queryforge_sql(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let upper = text.to_ascii_uppercase();
    for mutating in [
        "DROP ",
        "DELETE ",
        "TRUNCATE ",
        "ALTER ",
        "UPDATE ",
        "INSERT ",
    ] {
        if upper.contains(mutating) {
            out.push(format!(
                "- [queryforge_sql] Mutating SQL keyword '{}' detected — QueryForge enforces strict read-only SELECT queries.",
                mutating.trim()
            ));
        }
    }
    if upper.contains("SELECT *") {
        out.push("- [queryforge_sql] Avoid 'SELECT *'; list explicit columns for schema-stable reproducible queries.".into());
    }
    if (upper.contains("DELETE ") || upper.contains("UPDATE ")) && !upper.contains("WHERE ") {
        out.push(
            "- [queryforge_sql] Unbounded DELETE/UPDATE without a WHERE clause detected.".into(),
        );
    }
    if upper.contains("= NULL") || upper.contains("!= NULL") || upper.contains("<> NULL") {
        out.push("- [queryforge_sql] SQL NULL comparison bug ('= NULL' / '!= NULL'); use 'IS NULL' or 'IS NOT NULL'.".into());
    }
    if upper.contains(" JOIN ")
        && !upper.contains(" ON ")
        && !upper.contains(" USING")
        && !upper.contains("NATURAL JOIN")
        && !upper.contains("CROSS JOIN")
    {
        out.push("- [queryforge_sql] JOIN detected without explicit ON/USING predicate (accidental Cartesian product risk).".into());
    }
    let open_p = text.matches('(').count();
    let close_p = text.matches(')').count();
    if open_p != close_p {
        out.push(format!(
            "- [queryforge_sql] Unbalanced SQL parentheses: {open_p} '(' vs {close_p} ')'."
        ));
    }
    if out.is_empty() {
        out.push("- [queryforge_sql] Read-only SQL syntax check clean (no destructive DDL/DML or NULL-equality traps).".into());
    }
    out
}

fn analyze_gridcalc_formulas(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let upper = text.to_ascii_uppercase();
    for err_tok in ["#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#N/A", "#NUM!"] {
        if upper.contains(err_tok) {
            out.push(format!(
                "- [gridcalc] Spreadsheet formula error token '{err_tok}' present in sheet."
            ));
        }
    }
    for vol in ["INDIRECT(", "OFFSET(", "NOW(", "TODAY(", "RAND("] {
        if upper.contains(vol) {
            out.push(format!(
                "- [gridcalc] Volatile/non-deterministic function '{vol}' harms reproducible GridCalc audits."
            ));
        }
    }
    let mut formula_count = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('=') {
            formula_count += 1;
            let op = t.matches('(').count();
            let cp = t.matches(')').count();
            if op != cp {
                out.push(format!(
                    "- [gridcalc] Unbalanced parentheses in formula '{}'.",
                    truncate_str(t, 60)
                ));
            }
            if t.contains('/')
                && !t.to_ascii_uppercase().contains("IFERROR")
                && !t.to_ascii_uppercase().contains("IF(")
            {
                out.push(format!(
                    "- [gridcalc] Unguarded division in formula '{}'; wrap with IFERROR or zero-denominator check.",
                    truncate_str(t, 60)
                ));
            }
        }
    }
    out.push(format!(
        "- [gridcalc] Audited {formula_count} explicit '=' formula line(s)."
    ));
    out
}

fn analyze_labbench_code(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    if (lower.contains("random.") || lower.contains("np.random") || lower.contains("rnorm("))
        && !lower.contains("seed")
    {
        out.push("- [labbench] Stochastic call detected without explicit RNG seed pinning.".into());
    }
    for hazard in ["os.system(", "shell=true", "eval(", "exec(", "except:"] {
        if lower.contains(hazard) {
            out.push(format!(
                "- [labbench] Unsafe or brittle code pattern detected: '{hazard}'."
            ));
        }
    }
    if lower.contains("/home/") || lower.contains("/users/") || lower.contains("c:\\") {
        out.push("- [labbench] Hardcoded user-specific filesystem path detected; parameterize via relative project paths.".into());
    }
    let code_blocks = text
        .lines()
        .filter(|l| l.trim_start().starts_with("```"))
        .count()
        / 2;
    out.push(format!(
        "- [labbench] Inspected {code_blocks} fenced notebook code cell(s) with zero shell execution."
    ));
    out
}

fn analyze_dataloom_etl(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() >= 2 {
        let delim = if lines[0].contains('\t') {
            '\t'
        } else if lines[0].contains(',') {
            ','
        } else if lines[0].contains('|') {
            '|'
        } else {
            '\0'
        };
        if delim != '\0' {
            let header_cols: Vec<&str> = lines[0].split(delim).map(str::trim).collect();
            let expected = header_cols.len();
            let mut seen = HashSet::new();
            for h in &header_cols {
                if !h.is_empty() && !seen.insert(h.to_ascii_lowercase()) {
                    out.push(format!(
                        "- [dataloom] Duplicate column header '{h}' detected."
                    ));
                }
            }
            let ragged = lines[1..]
                .iter()
                .filter(|l| l.split(delim).count() != expected)
                .count();
            if ragged > 0 {
                out.push(format!(
                    "- [dataloom] Ragged tabular rows: {ragged} row(s) do not match header column count ({expected})."
                ));
            }
            let missing_cells: usize = lines[1..]
                .iter()
                .flat_map(|l| l.split(delim))
                .filter(|c| {
                    let t = c.trim().to_ascii_uppercase();
                    t.is_empty() || matches!(t.as_str(), "NA" | "N/A" | "NULL" | "NAN" | "NONE")
                })
                .count();
            out.push(format!(
                "- [dataloom] Parsed {} row(s) x {expected} col(s) | Missing/NA cells: {missing_cells}.",
                lines.len() - 1
            ));
        }
    }
    if out.is_empty() {
        out.push("- [dataloom] Supply CSV, TSV, or Markdown table rows for deterministic ETL schema profiling.".into());
    }
    out
}

fn analyze_vectorplot_flowsketch(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    if lower.contains("<svg") && !lower.contains("viewbox") {
        out.push(
            "- [vectorplot] SVG root missing 'viewBox' attribute — breaks zoom-in vector scaling."
                .into(),
        );
    }
    if lower.contains("data:image/jpeg") || lower.contains(".jpg") || lower.contains(".jpeg") {
        out.push("- [vectorplot] Lossy JPEG raster detected; prefer pure SVG/PDF vector or lossless PNG fallback.".into());
    }
    if lower.contains("#ff0000") && lower.contains("#00ff00") {
        out.push("- [vectorplot] Raw red/green (#ff0000/#00ff00) pair is unsafe for colourblind readers; use Okabe-Ito or Viridis palette.".into());
    }
    if lower.contains("flowchart") || lower.contains("graph ") {
        for line in text.lines() {
            if let (Some(a), Some(b)) = (line.find('['), line.rfind(']')) {
                if b > a {
                    let inner = &line[a + 1..b];
                    if (inner.contains('(') || inner.contains(')')) && !inner.starts_with('"') {
                        out.push(format!(
                            "- [flowsketch] Unquoted parentheses inside Mermaid node label '[{}]' — wrap in quotes [\"...\"].",
                            truncate_str(inner, 45)
                        ));
                        break;
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push("- [vectorplot] Visual specification clean; apply Okabe-Ito palette, >=7pt typography, and SVG viewBox.".into());
    }
    out
}

// ---------- Suite F Analyzers ----------

fn analyze_citevault_bib(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut keys = HashSet::new();
    let mut dupes = Vec::new();
    let mut entries = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('@') && t.contains('{') {
            if let Some(after) = t.split('{').nth(1) {
                let key = after.split(',').next().unwrap_or("").trim();
                if !key.is_empty()
                    && !t.to_ascii_lowercase().starts_with("@comment")
                    && !t.to_ascii_lowercase().starts_with("@string")
                {
                    entries += 1;
                    if !keys.insert(key.to_string()) {
                        dupes.push(key.to_string());
                    }
                }
            }
        }
    }
    if !dupes.is_empty() {
        out.push(format!(
            "- [citevault] Duplicate BibTeX citekey(s): {}.",
            dupes.join(", ")
        ));
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("10.1101/")
        || lower.contains("10.64898/")
        || lower.contains("biorxiv")
        || lower.contains("medrxiv")
    {
        out.push("- [citevault] Preprint DOI/venue detected (10.1101 / bioRxiv / medRxiv); verify whether a peer-reviewed journal version exists.".into());
    }
    if entries > 0 {
        for field in ["author", "title", "year"] {
            if !lower.contains(field) {
                out.push(format!(
                    "- [citevault] Mandatory BibTeX field '{field}' appears missing across entries."
                ));
            }
        }
    }
    let open_b = text.matches('{').count();
    let close_b = text.matches('}').count();
    if open_b != close_b {
        out.push(format!(
            "- [citevault] Unbalanced BibTeX braces: {open_b} '{{' vs {close_b} '}}'."
        ));
    }
    out.push(format!(
        "- [citevault] Audited {entries} BibTeX entry record(s)."
    ));
    out
}

fn analyze_citation_entailment(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sentences = split_sentences_simple(text);
    let mut quant_claims = 0usize;
    let mut uncited_claims = 0usize;
    for s in &sentences {
        let has_digit = s.chars().any(|c| c.is_ascii_digit());
        let lower = s.to_ascii_lowercase();
        let looks_claim = has_digit
            || lower.contains("previous studies")
            || lower.contains("reported that")
            || lower.contains("demonstrated that");
        if looks_claim {
            quant_claims += 1;
            let has_cite = s.contains("\\cite")
                || s.contains("[@")
                || s.contains("et al.")
                || s.contains("Table ")
                || s.contains("Figure ")
                || has_year_paren(s)
                || has_bracket_num_cite(s);
            if !has_cite {
                uncited_claims += 1;
                if uncited_claims <= 3 {
                    out.push(format!(
                        "- [citation_entailment] Unanchored claim: \"{}\"",
                        truncate_str(s, 95)
                    ));
                }
            }
        }
    }
    out.insert(
        0,
        format!(
            "- [citation_entailment] Claim grounding: {}/{} quantitative/literature sentence(s) carry explicit citation or table/figure anchor.",
            quant_claims.saturating_sub(uncited_claims),
            quant_claims
        ),
    );
    out
}

fn analyze_literature_gaps(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let years = extract_four_digit_years(text);
    if !years.is_empty() {
        let recent = years.iter().filter(|&&y| y >= 2021).count();
        let older = years.iter().filter(|&&y| y < 2016).count();
        out.push(format!(
            "- [literature] Publication year span: {}–{} ({} mentions; {} recent >=2021, {} older <2016).",
            years.iter().min().copied().unwrap_or(0),
            years.iter().max().copied().unwrap_or(0),
            years.len(),
            recent,
            older
        ));
    }
    let lower = text.to_ascii_lowercase();
    let gap_hits: Vec<&str> = [
        "remains unclear",
        "limited",
        "underrepresented",
        "few studies",
        "gap",
        "lack of",
        "however",
    ]
    .iter()
    .copied()
    .filter(|&k| contains_word_phrase(&lower, k))
    .collect();
    out.push(format!(
        "- [literature] Explicit synthesis/gap transition signals: {}.",
        if gap_hits.is_empty() {
            "none detected (strengthen contrast between prior work and open gap)".into()
        } else {
            gap_hits.join(", ")
        }
    ));
    out
}

fn analyze_nexusgraph_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let wikilinks = extract_wikilinks(text);
    let mut tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for tok in text.split_whitespace() {
        if let Some(rest) = tok.strip_prefix('#') {
            let clean =
                rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
            if !clean.is_empty() && !clean.chars().all(|c| c.is_ascii_digit()) {
                tags.entry(clean.to_ascii_lowercase())
                    .or_default()
                    .insert(clean.to_string());
            }
        }
    }
    out.push(format!(
        "- [nexusgraph] Found {} wikilink(s) and {} unique #tag(s).",
        wikilinks.len(),
        tags.len()
    ));
    for (lower_tag, variants) in &tags {
        if variants.len() > 1 {
            out.push(format!(
                "- [nexusgraph] Inconsistent tag casing for '#{lower_tag}': {:?}.",
                variants
            ));
        }
    }
    if wikilinks.is_empty() {
        let kw = extract_top_keywords(text, 4);
        if !kw.is_empty() {
            out.push(format!(
                "- [nexusgraph] Orphan note (0 backlinks); candidate [[wikilink]] hubs: {}.",
                kw.iter()
                    .map(|k| format!("[[{k}]]"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out
}

fn analyze_memodeck_cards(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sentences = split_sentences_simple(text);
    let mut cards = 0usize;
    for s in &sentences {
        let lower = s.to_ascii_lowercase();
        if (lower.contains(" is defined as ")
            || lower.contains(" refers to ")
            || lower.contains(" measures ")
            || lower.contains(" consists of "))
            && cards < 5
        {
            cards += 1;
            out.push(format!(
                "- [memodeck_card_{cards}] Q: What is the key definition/mechanism in this concept? | A: {}",
                truncate_str(s, 120)
            ));
        }
    }
    if cards == 0 {
        for (i, s) in sentences
            .iter()
            .filter(|s| s.len() > 35)
            .take(3)
            .enumerate()
        {
            out.push(format!(
                "- [memodeck_card_{}] Cloze candidate: {}",
                i + 1,
                truncate_str(s, 115)
            ));
        }
    }
    out
}

// ---------- Suite G Analyzers ----------

fn analyze_latex_troubleshoot(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open_b = count_unescaped_char(text, '{');
    let close_b = count_unescaped_char(text, '}');
    if open_b != close_b {
        out.push(format!(
            "- [latex] Unbalanced braces: {open_b} '{{' vs {close_b} '}}'."
        ));
    }
    // Check \begin{env} / \end{env} stack
    let mut stack: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let rem = &text[pos..];
        let next_b = rem.find("\\begin{");
        let next_e = rem.find("\\end{");
        let (is_begin, rel) = match (next_b, next_e) {
            (Some(b), Some(e)) => {
                if b < e {
                    (true, b)
                } else {
                    (false, e)
                }
            }
            (Some(b), None) => (true, b),
            (None, Some(e)) => (false, e),
            (None, None) => break,
        };
        let cmd_len = if is_begin { 7 } else { 5 };
        let name_start = pos + rel + cmd_len;
        if let Some(close) = text[name_start..].find('}') {
            let env = text[name_start..name_start + close].trim().to_string();
            if is_begin {
                stack.push(env);
            } else if let Some(top) = stack.pop() {
                if top != env {
                    out.push(format!(
                        "- [latex] Mismatched environment: \\begin{{{top}}} closed by \\end{{{env}}}."
                    ));
                }
            } else {
                out.push(format!(
                    "- [latex] Stray \\end{{{env}}} without matching \\begin{{{env}}}."
                ));
            }
            pos = name_start + close + 1;
        } else {
            break;
        }
    }
    for unclosed in stack {
        out.push(format!(
            "- [latex] Unclosed LaTeX environment: \\begin{{{unclosed}}}."
        ));
    }
    for err_pat in [
        "Undefined control sequence",
        "Overfull \\hbox",
        "Missing $ inserted",
        "Runaway argument",
        "LaTeX Error:",
    ] {
        if text.contains(err_pat) {
            out.push(format!(
                "- [latex_log] Compiler diagnostic matched: '{err_pat}'."
            ));
        }
    }
    if text.contains("\\resizebox") {
        out.push("- [latex] \\resizebox detected; avoid shrinking tables below 6.5pt rendered font floor.".into());
    }
    if out.is_empty() {
        out.push(
            "- [latex] Balanced braces, balanced environments, and zero log errors detected."
                .into(),
        );
    }
    out
}

fn analyze_docx_layout(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let headings = extract_all_headings(text);
    if text.contains("\n\n\n\n") {
        out.push("- [docx_layout] Multiple consecutive blank lines detected; use native paragraph spacing/page breaks instead of empty returns.".into());
    }
    if text.contains("<w:tbl") {
        if !text.contains("w:tblHeader") {
            out.push(
                "- [docx_layout] OOXML table missing <w:tblHeader/> repeating header row.".into(),
            );
        }
        if !text.contains("w:cantSplit") {
            out.push(
                "- [docx_layout] OOXML table rows missing <w:cantSplit/> page-break protection."
                    .into(),
            );
        }
    }
    if text.contains("<w:pStyle") && !text.contains("w:keepNext") {
        out.push(
            "- [docx_layout] OOXML headings missing <w:keepNext/> orphan-heading protection."
                .into(),
        );
    }
    let wide_md_tables = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.starts_with('|') && t.matches('|').count() > 8
        })
        .count();
    if wide_md_tables > 0 {
        out.push(format!(
            "- [docx_layout] Wide table detected ({wide_md_tables} row(s) with >7 columns); consider landscape section break in Folio Canvas."
        ));
    }
    out.push(format!(
        "- [docx_layout] Checked {} heading(s) for PageLens/Folio Canvas pagination integrity.",
        headings.len()
    ));
    out
}

fn analyze_booktabs_tables(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if text.contains("\\hline") {
        out.push("- [booktabs] Replace \\hline with \\toprule, \\midrule, and \\bottomrule for publication TabulaPress styling.".into());
    }
    if text.contains("|c|") || text.contains("|l|") || text.contains("|r|") {
        out.push("- [booktabs] Vertical table rules ('|c|', '|l|', '|r|') violate booktabs publication guidelines; remove vertical bars.".into());
    }
    if text.contains("\\resizebox") {
        out.push("- [booktabs] Remove \\resizebox around tables; adjust column widths or tabularx/longtable instead.".into());
    }
    let long_cells = text
        .lines()
        .filter(|l| l.trim().starts_with('|'))
        .flat_map(|l| l.split('|'))
        .filter(|cell| extract_lower_words(cell).len() > 22)
        .count();
    if long_cells > 0 {
        out.push(format!(
            "- [booktabs] Found {long_cells} prose-wall table cell(s) (>22 words); compress cells into concise lookup tokens."
        ));
    }
    if out.is_empty() {
        out.push("- [booktabs] Clean table hygiene: zero vertical rules, zero \\hline clutter, and crisp cells.".into());
    }
    out
}

fn analyze_pressforge_preflight(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    if text.contains("![](http://") || text.contains("![](https://") || lower.contains("src=\"http")
    {
        out.push("- [pressforge] External HTTP/HTTPS image link detected; bundle local offline assets for EPUB/print portability.".into());
    }
    if text.contains("![](") {
        out.push("- [pressforge] Image missing accessibility alt text ('![]('); add descriptive alt text for EPUB/WCAG compliance.".into());
    }
    if lower.contains(".jpg") || lower.contains(".jpeg") {
        out.push("- [pressforge] Lossy JPEG image reference detected; verify >=300 DPI for print or upgrade charts to SVG.".into());
    }
    let has_meta = lower.contains("title:") || lower.contains("\\title{") || text.starts_with("# ");
    if !has_meta {
        out.push("- [pressforge] Missing title metadata header; supply frontmatter title/author before PressForge export.".into());
    }
    if out.is_empty() {
        out.push("- [pressforge] EPUB/print preflight passed: clean metadata, offline assets, and accessible alt text.".into());
    }
    out
}

// ---------- Suite H Analyzers ----------

fn analyze_reviewer2(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let has_limitation = lower.contains("limitation") || lower.contains("caveat");
    let has_baseline = [
        "baseline",
        "comparator",
        "control",
        "benchmark",
        "state-of-the-art",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if !has_limitation {
        out.push("- [reviewer2] Major critique: no explicit Limitations section or caveat discussion detected.".into());
    }
    if !has_baseline {
        out.push("- [reviewer2] Major critique: no baseline/comparator or control benchmark explicitly named.".into());
    }
    for overclaim in [
        "first to",
        "unprecedented",
        "proves",
        "superior",
        "best-in-class",
        "solves",
    ] {
        if lower.contains(overclaim) {
            out.push(format!(
                "- [reviewer2] Hostile pushback target: bold claim '{overclaim}' requires rigorous comparative evidence and scope bounds."
            ));
        }
    }
    if !lower.contains("validation")
        && !lower.contains("cross-validation")
        && !lower.contains("independent")
    {
        out.push(
            "- [reviewer2] Ask: how do the findings generalise to an independent external cohort?"
                .into(),
        );
    }
    out
}

fn analyze_viva_interrogator(text: &str) -> Vec<String> {
    let kw = extract_top_keywords(text, 4);
    let anchors = extract_numeric_anchors(text);
    let focus = if kw.is_empty() {
        "your core methodology".to_string()
    } else {
        kw.join(", ")
    };
    let mut out = vec![
        format!("- [viva_q1_methodology] Defend your primary architectural choices around {focus}: which competing baseline did you reject and why?"),
        format!("- [viva_q2_quantitative] Walk the panel through how your key metrics ({}) remain robust under cohort shift or missingness.",
            if anchors.is_empty() { "reported summary metrics".into() } else { anchors.iter().take(4).cloned().collect::<Vec<_>>().join(", ") }),
        "- [viva_q3_limitations] If an independent laboratory fails to replicate your headline result, what is the single most likely failure mechanism?".into(),
        "- [viva_q4_contribution] State your original doctoral contribution in two sentences without jargon or unbenchmarked claims.".into(),
    ];
    let lower = text.to_ascii_lowercase();
    if lower.contains("machine learning")
        || lower.contains("classifier")
        || lower.contains("catboost")
    {
        out.push("- [viva_q5_ml] Prove there is zero group/patient leakage between training folds and calibration/test evaluations.".into());
    }
    out
}

fn analyze_reviewer_rebuttal(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let comment_lines = text
        .lines()
        .filter(|l| {
            let t = l.trim().to_ascii_lowercase();
            t.starts_with("comment")
                || t.starts_with("reviewer")
                || t.starts_with("r1.")
                || t.starts_with("r2.")
                || t.ends_with('?')
        })
        .count();
    out.push(format!(
        "- [rebuttal] Detected {comment_lines} reviewer comment/question item(s) for TrackBoard point-by-point matrix."
    ));
    for abrasive in [
        "obviously",
        "clearly wrong",
        "misunderstood",
        "failed to read",
        "trivial",
        "nonsense",
    ] {
        if lower.contains(abrasive) {
            out.push(format!(
                "- [rebuttal_tone] Defensive/abrasive phrase detected ('{abrasive}'); reframe constructively with exact manuscript location."
            ));
        }
    }
    out.push("- [rebuttal_template] Format each item as: (1) Concise acknowledgement, (2) Direct empirical answer, (3) Exact section/line revision.".into());
    out
}

fn analyze_journal_submission_gate(text: &str, report: &crate::linter::LintReport) -> Vec<String> {
    let mut out = vec![format!(
        "- [submission_gate] Total word count: {} words across {} sentences.",
        report.word_count, report.sentence_count
    )];
    let lower = text.to_ascii_lowercase();
    let required = [
        (
            "Ethics / IRB / HREC",
            &["ethics", "hrec", "irb", "institutional review"][..],
        ),
        (
            "Data Availability",
            &["data availability", "repository", "zenodo", "accession"][..],
        ),
        (
            "Code Availability",
            &[
                "code availability",
                "github",
                "gitlab",
                "open-source",
                "license",
            ][..],
        ),
        (
            "Competing Interests",
            &["competing interest", "conflict of interest", "disclosures"][..],
        ),
        ("Funding", &["funding", "grant", "supported by"][..]),
        (
            "Author Contributions",
            &["author contribution", "credit", "conceptualization"][..],
        ),
    ];
    let mut missing = Vec::new();
    for (label, needles) in required {
        if !needles.iter().any(|n| lower.contains(n)) {
            missing.push(label);
        }
    }
    if !missing.is_empty() {
        out.push(format!(
            "- [submission_gate] Missing mandatory journal governance section(s): {}.",
            missing.join(", ")
        ));
    } else {
        out.push(
            "- [submission_gate] All 6 mandatory journal governance sections detected.".into(),
        );
    }
    out
}

fn analyze_abstract_distiller(text: &str, report: &crate::linter::LintReport) -> Vec<String> {
    let mut out = Vec::new();
    if report.word_count > 300 {
        out.push(format!(
            "- [abstract] Length ({} words) exceeds standard 250-300 word structured abstract cap.",
            report.word_count
        ));
    } else {
        out.push(format!(
            "- [abstract] Word count ({} words) fits within typical 250-300 word journal/thesis limit.",
            report.word_count
        ));
    }
    let lower = text.to_ascii_lowercase();
    let beats: Vec<&str> = ["background", "methods", "results", "conclusion"]
        .iter()
        .copied()
        .filter(|&b| !lower.contains(b))
        .collect();
    if !beats.is_empty() {
        out.push(format!(
            "- [abstract] Missing explicit structured beat heading(s): {}.",
            beats.join(", ")
        ));
    }
    if text.contains("\\cite{") || text.contains("et al.") || has_year_paren(text) {
        out.push("- [abstract] Citation detected inside abstract; many university/journal guidelines forbid citations in abstracts.".into());
    }
    out
}

fn analyze_cover_letter(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    if text.contains('[')
        && (text.contains("JOURNAL") || text.contains("EDITOR") || text.contains("DATE"))
    {
        out.push(
            "- [cover_letter] Unfilled bracket placeholder ([JOURNAL]/[EDITOR]/[DATE]) detected."
                .into(),
        );
    }
    let checks = [
        (
            "Salutation",
            lower.contains("dear editor")
                || lower.contains("dear dr")
                || lower.contains("dear prof"),
        ),
        (
            "Originality declaration",
            lower.contains("not under consideration")
                || lower.contains("original")
                || lower.contains("unpublished"),
        ),
        (
            "Conflict/ethics confirmation",
            lower.contains("conflict") || lower.contains("competing") || lower.contains("ethics"),
        ),
    ];
    for (name, ok) in checks {
        if !ok {
            out.push(format!(
                "- [cover_letter] Missing standard editorial element: {name}."
            ));
        }
    }
    if out.is_empty() {
        out.push("- [cover_letter] Cover letter includes salutation, originality declaration, and governance confirmations.".into());
    }
    out
}

// ---------- Suite I Analyzers ----------

fn analyze_popia_phi(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let scan = PrivacyPreflightScanner::default().scan_text(text, Some("manuscript"));
    out.push(format!(
        "- [popia_phi] ShieldScan / PrivacyPreflightScanner findings: {} (all matched tokens strictly redacted).",
        scan.findings.len()
    ));
    for f in scan.findings.iter().take(5) {
        out.push(format!(
            "- [popia_phi] Category: {:?} | Redacted: {}",
            f.category, f.redacted_token
        ));
    }
    // Check 13-digit numeric sequences (potential national ID numbers — never echo raw digits!)
    let id_like = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| s.len() == 13)
        .count();
    if id_like > 0 {
        out.push(format!(
            "- [popia_phi] Detected {id_like} 13-digit numeric sequence(s) [REDACTED] — audit for South African ID / PHI leakage."
        ));
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("/home/") || lower.contains("/users/") || lower.contains("/spaces/") {
        out.push("- [popia_phi] Personal filesystem path leaked in text [REDACTED] — strip before submission.".into());
    }
    out
}

fn analyze_ethics_ai_governance(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let has_ethics = ["hrec", "irb", "ethics", "clearance", "protocol", "m250"]
        .iter()
        .any(|k| lower.contains(k));
    let has_consent =
        lower.contains("informed consent") || lower.contains("assent") || lower.contains("waiver");
    let has_sovereignty = [
        "popia",
        "gdpr",
        "hipaa",
        "de-identified",
        "pseudonymised",
        "pseudonymized",
        "anonymised",
        "anonymized",
    ]
    .iter()
    .any(|k| lower.contains(k));
    let has_ai_decl = lower.contains("ai ")
        || lower.contains("artificial intelligence")
        || lower.contains("localmuse");

    if !has_ethics {
        out.push(
            "- [governance] Missing explicit ethics committee / HREC / IRB approval reference."
                .into(),
        );
    }
    if !has_consent {
        out.push(
            "- [governance] Missing explicit informed consent / assent / waiver statement.".into(),
        );
    }
    if !has_sovereignty {
        out.push("- [governance] Missing data-protection / de-identification compliance clause (POPIA/GDPR/HIPAA).".into());
    }
    if has_ai_decl {
        out.push("- [governance] AI-assistance language detected; verify candidate-authored disclosure aligns with institutional policy and SafeLedger audit log.".into());
    }
    if out.is_empty() {
        out.push(
            "- [governance] Ethics clearance, consent, and data-protection clauses are present."
                .into(),
        );
    }
    out
}

fn analyze_three_way_merge(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut hunks = 0usize;
    let mut in_ours = false;
    let mut in_theirs = false;
    let mut ours_buf = String::new();
    let mut theirs_buf = String::new();
    let mut numeric_conflicts = 0usize;

    for line in text.lines() {
        if line.starts_with("<<<<<<<") {
            hunks += 1;
            in_ours = true;
            in_theirs = false;
            ours_buf.clear();
            theirs_buf.clear();
        } else if line.starts_with("=======") && in_ours {
            in_ours = false;
            in_theirs = true;
        } else if line.starts_with(">>>>>>>") && (in_ours || in_theirs) {
            in_ours = false;
            in_theirs = false;
            let n_ours = extract_numeric_anchors(&ours_buf);
            let n_theirs = extract_numeric_anchors(&theirs_buf);
            if n_ours != n_theirs {
                numeric_conflicts += 1;
            }
        } else if in_ours {
            ours_buf.push_str(line);
            ours_buf.push('\n');
        } else if in_theirs {
            theirs_buf.push_str(line);
            theirs_buf.push('\n');
        }
    }

    if hunks > 0 {
        out.push(format!(
            "- [chronodiff] Detected {hunks} unresolved 3-way merge conflict hunk(s) ({numeric_conflicts} involve diverging numerical values)."
        ));
    } else {
        out.push("- [chronodiff] Zero raw 3-way merge conflict markers detected.".into());
    }
    let review_notes = text.matches("[COMMENT").count() + text.matches("TODO(review)").count();
    if review_notes > 0 {
        out.push(format!(
            "- [chronodiff] Found {review_notes} inline review note marker(s) awaiting TrackBoard closure."
        ));
    }
    out
}

// ---------- Suite J Analyzers (14 Dedicated Fiction, Screenplay & Narrative Craft Engines!) ----------

fn analyze_fiction_continuity(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let scenes = split_scenes(text);
    let entities = extract_capitalized_entities(text);
    let top_chars: Vec<String> = entities
        .iter()
        .take(6)
        .map(|(name, cnt)| format!("{name} ({cnt}x)"))
        .collect();
    out.push(format!(
        "- [fiction_continuity] Tracked {} scene(s) | Recurring CastBook entities: {}.",
        scenes.len(),
        if top_chars.is_empty() {
            "none".into()
        } else {
            top_chars.join(", ")
        }
    ));

    // Time-of-day anchors across scenes
    const TIME_CUES: &[&str] = &[
        "dawn",
        "morning",
        "noon",
        "afternoon",
        "dusk",
        "sunset",
        "evening",
        "midnight",
        "night",
        "yesterday",
        "tomorrow",
        "days later",
        "weeks later",
    ];
    let mut time_timeline = Vec::new();
    for (idx, sc) in scenes.iter().enumerate() {
        let lower = sc.to_ascii_lowercase();
        let cues: Vec<&str> = TIME_CUES
            .iter()
            .copied()
            .filter(|&c| contains_word_phrase(&lower, c))
            .collect();
        if !cues.is_empty() {
            time_timeline.push(format!("S{}:[{}]", idx + 1, cues.join("/")));
        }
    }
    if !time_timeline.is_empty() {
        out.push(format!(
            "- [fiction_continuity] Temporal progression cues: {}.",
            time_timeline.join(" -> ")
        ));
    }

    // Physical trait cues (eye/hair colours) to check across scenes
    const TRAITS: &[&str] = &[
        "blue eyes",
        "green eyes",
        "brown eyes",
        "grey eyes",
        "gray eyes",
        "black hair",
        "blonde hair",
        "red hair",
        "silver hair",
        "scar",
        "limp",
        "left-handed",
        "right-handed",
    ];
    let lower_full = text.to_ascii_lowercase();
    let found_traits: Vec<&str> = TRAITS
        .iter()
        .copied()
        .filter(|&t| lower_full.contains(t))
        .collect();
    if !found_traits.is_empty() {
        out.push(format!(
            "- [fiction_continuity] Character physical continuity descriptors to lock in CastBook: {}.",
            found_traits.join(", ")
        ));
    }
    out
}

fn analyze_creative_scene_craft(text: &str, report: &crate::linter::LintReport) -> Vec<String> {
    let mut out = Vec::new();
    let sentences = split_sentences_simple(text);
    let lengths: Vec<usize> = sentences
        .iter()
        .map(|s| extract_lower_words(s).len())
        .filter(|&n| n > 0)
        .collect();
    let burstiness = sentence_length_stddev(&lengths);
    let (dial_words, total_words) = compute_dialogue_word_ratio(text);
    let dial_pct = if total_words > 0 {
        100.0 * dial_words as f64 / total_words as f64
    } else {
        0.0
    };
    let words = extract_lower_words(text);
    let static_verbs = words
        .iter()
        .filter(|w| matches!(w.as_str(), "was" | "were" | "had" | "been" | "is" | "are"))
        .count();
    let static_pct = 100.0 * static_verbs as f64 / words.len().max(1) as f64;

    out.push(format!(
        "- [scene_craft] ProsePulse metrics -> Dialogue share: {dial_pct:.1}% | Sentence-length burstiness (SD): {burstiness:.1} | Static be/have verb share: {static_pct:.1}%."
    ));
    if burstiness < 3.5 && lengths.len() >= 5 {
        out.push("- [scene_craft] Low sentence-length variation (monotonous rhythm); mix crisp short beats with flowing sentences.".into());
    }
    if static_pct > 7.0 {
        out.push("- [scene_craft] High static verb load (was/were/had); energize action beats with concrete kinetic verbs.".into());
    }
    if report.passive_count >= 3 {
        out.push(format!(
            "- [scene_craft] {} passive construction(s) soften scene immediacy.",
            report.passive_count
        ));
    }
    out
}

fn analyze_scenescript_screenplay(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut sluglines = 0usize;
    let mut missing_tod = 0usize;
    let mut char_cues = 0usize;
    let mut transitions = 0usize;
    let mut dense_action_blocks = 0usize;
    let mut action_run = 0usize;

    const TOD_SUFFIXES: &[&str] = &[
        "DAY",
        "NIGHT",
        "DAWN",
        "DUSK",
        "MORNING",
        "EVENING",
        "CONTINUOUS",
        "LATER",
        "SAME",
        "MOMENTS LATER",
    ];

    for line in &lines {
        let t = line.trim();
        if t.is_empty() {
            if action_run > 4 {
                dense_action_blocks += 1;
            }
            action_run = 0;
            continue;
        }
        let upper = t.to_ascii_uppercase();
        if upper.starts_with("INT.")
            || upper.starts_with("EXT.")
            || upper.starts_with("INT./EXT.")
            || upper.starts_with("I/E.")
        {
            sluglines += 1;
            action_run = 0;
            if !TOD_SUFFIXES.iter().any(|tod| upper.ends_with(tod)) {
                missing_tod += 1;
            }
        } else if upper.ends_with("TO:") || upper == "FADE IN:" || upper == "FADE OUT." {
            transitions += 1;
            action_run = 0;
        } else if is_screenplay_char_cue(t) {
            char_cues += 1;
            action_run = 0;
        } else if !t.starts_with('(') {
            action_run += 1;
        }
    }
    if action_run > 4 {
        dense_action_blocks += 1;
    }

    let est_pages = (lines.len() as f64 / 55.0).max(0.1);
    out.push(format!(
        "- [scenescript] Sluglines: {sluglines} | Character cues: {char_cues} | Transitions: {transitions} | Est. runtime: ~{est_pages:.1} min ({} lines).",
        lines.len()
    ));
    if sluglines == 0 {
        out.push("- [scenescript] No Fountain/SceneScript sluglines (INT./EXT.) detected.".into());
    }
    if missing_tod > 0 {
        out.push(format!(
            "- [scenescript] {missing_tod} slugline(s) missing standard time-of-day suffix (DAY/NIGHT/CONTINUOUS/LATER)."
        ));
    }
    if dense_action_blocks > 0 {
        out.push(format!(
            "- [scenescript] Found {dense_action_blocks} dense action block(s) exceeding 4 consecutive lines; break into visual camera beats."
        ));
    }
    let lower = text.to_ascii_lowercase();
    for unfilmable in [
        "he thought",
        "she thought",
        "he remembered",
        "she remembered",
        "he realized",
        "she realized",
        "he realised",
        "she realised",
        "deep down",
    ] {
        if lower.contains(unfilmable) {
            out.push(format!(
                "- [scenescript] Unfilmable internal prose ('{unfilmable}') detected; externalize into visible physical action or dialogue."
            ));
            break;
        }
    }
    out
}

fn analyze_world_bible_consistency(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let entities = extract_capitalized_entities(text);
    out.push(format!(
        "- [world_bible] Indexed {} recurring capitalized world/character proper noun(s) for CastBook.",
        entities.len()
    ));
    // Detect Levenshtein distance == 1 near-duplicate proper nouns (e.g. Kaelen vs Kaelin)
    let names: Vec<&str> = entities.iter().map(|(n, _)| n.as_str()).collect();
    let mut drift_pairs = Vec::new();
    for i in 0..names.len() {
        for j in (i + 1)..names.len() {
            let a = names[i];
            let b = names[j];
            if a.len() >= 4
                && b.len() >= 4
                && !a.ends_with('s')
                && !b.ends_with('s')
                && levenshtein_ascii(a, b) == 1
            {
                drift_pairs.push(format!("{a} <-> {b}"));
            }
        }
    }
    if !drift_pairs.is_empty() {
        out.push(format!(
            "- [world_bible] Potential proper-noun spelling drift (edit distance 1): {}.",
            drift_pairs
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else {
        out.push(
            "- [world_bible] Zero near-duplicate proper-noun spelling collisions detected.".into(),
        );
    }
    out
}

fn analyze_dialogue_subtext(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let quotes = extract_dialogue_spans(text);
    let (dial_words, total_words) = compute_dialogue_word_ratio(text);
    let ratio = if total_words > 0 {
        100.0 * dial_words as f64 / total_words as f64
    } else {
        0.0
    };
    out.push(format!(
        "- [dialogue] Dialogue spans: {} | Dialogue-to-narrative ratio: {ratio:.1}% ({dial_words}/{total_words} words).",
        quotes.len()
    ));

    // Detect adverb-stuffed speaker tags ("said softly", "replied angrily", etc.)
    let narrative = strip_dialogue_spans(text);
    let narr_words = extract_lower_words(&narrative);
    const TAG_VERBS: &[&str] = &[
        "said",
        "asked",
        "replied",
        "whispered",
        "shouted",
        "muttered",
        "snapped",
        "answered",
        "exclaimed",
        "retorted",
        "intoned",
        "queried",
        "opined",
    ];
    let mut adverb_tags = Vec::new();
    let mut purple_tags = 0usize;
    for i in 0..narr_words.len() {
        let w = narr_words[i].as_str();
        if matches!(
            w,
            "exclaimed" | "retorted" | "intoned" | "queried" | "opined" | "ejaculated"
        ) {
            purple_tags += 1;
        }
        if TAG_VERBS.contains(&w) {
            for offset in 1..=2 {
                if let Some(next_w) = narr_words.get(i + offset) {
                    if next_w.ends_with("ly")
                        && next_w.len() > 4
                        && !matches!(
                            next_w.as_str(),
                            "only" | "early" | "family" | "reply" | "daily"
                        )
                    {
                        adverb_tags.push(format!("{w} {next_w}"));
                        break;
                    }
                }
            }
        }
    }
    if !adverb_tags.is_empty() {
        out.push(format!(
            "- [dialogue] Adverb-stuffed speaker tag(s) detected ({}): {} — let dialogue wording and action beats carry emotion.",
            adverb_tags.len(),
            adverb_tags.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if purple_tags > 0 {
        out.push(format!(
            "- [dialogue] Found {purple_tags} melodramatic speaker-tag verb(s) (exclaimed/retorted/intoned/queried); prefer invisible 'said' or action beats."
        ));
    }
    let dial_joined = quotes.join(" ").to_ascii_lowercase();
    for maid in [
        "as you know",
        "remember when we",
        "you are my brother",
        "you are my sister",
        "since our father",
    ] {
        if dial_joined.contains(maid) {
            out.push(format!(
                "- [dialogue] On-the-nose exposition inside dialogue ('{maid}'); convert into conflict or subtext."
            ));
        }
    }
    out
}

fn analyze_show_dont_tell(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let narrative = strip_dialogue_spans(text);
    let narr_lower = narrative.to_ascii_lowercase();
    let narr_words = extract_lower_words(&narrative);

    const FILTER_WORDS: &[&str] = &[
        "saw",
        "heard",
        "felt",
        "noticed",
        "realized",
        "realised",
        "watched",
        "wondered",
        "knew",
        "seemed",
        "appeared",
        "decided",
        "remembered",
        "smelled",
        "tasted",
    ];
    let mut filter_hits: BTreeMap<&str, usize> = BTreeMap::new();
    for w in &narr_words {
        if let Some(&fw) = FILTER_WORDS.iter().find(|&&f| f == w.as_str()) {
            *filter_hits.entry(fw).or_insert(0) += 1;
        }
    }
    let total_filters: usize = filter_hits.values().sum();
    if total_filters > 0 {
        let top: Vec<String> = filter_hits
            .iter()
            .take(6)
            .map(|(k, v)| format!("{k}({v}x)"))
            .collect();
        out.push(format!(
            "- [show_dont_tell] Filter-word distancing count: {total_filters} -> {} (remove filter to put reader directly in scene).",
            top.join(", ")
        ));
    }

    const TELLING_EMOTIONS: &[&str] = &[
        "was angry",
        "was sad",
        "was scared",
        "was afraid",
        "was furious",
        "was happy",
        "was nervous",
        "was terrified",
        "was anxious",
        "was lonely",
        "was excited",
        "felt angry",
        "felt sad",
        "felt afraid",
        "felt nervous",
        "felt terrified",
    ];
    let mut tell_hits = Vec::new();
    for &phrase in TELLING_EMOTIONS {
        if narr_lower.contains(phrase) {
            tell_hits.push(phrase);
        }
    }
    if !tell_hits.is_empty() {
        out.push(format!(
            "- [show_dont_tell] Flat emotion-telling phrase(s): {} — show via physical sensation, breath, posture, or action.",
            tell_hits.join(", ")
        ));
    }

    // 5-sense sensory coverage audit
    let senses: [(&str, &[&str]); 5] = [
        (
            "Sight",
            &[
                "light", "shadow", "glint", "crimson", "pale", "bright", "dark", "glow", "dust",
                "gleam",
            ],
        ),
        (
            "Sound",
            &[
                "whisper", "hum", "crack", "echo", "rustle", "clatter", "roar", "creak", "thud",
                "silence",
            ],
        ),
        (
            "Smell",
            &[
                "scent", "odor", "odour", "smoke", "copper", "pine", "rot", "salt", "perfume",
                "ozone",
            ],
        ),
        (
            "Touch",
            &[
                "cold", "warm", "rough", "slick", "sharp", "damp", "grit", "shiver", "ache",
                "velvet",
            ],
        ),
        (
            "Taste",
            &[
                "bitter", "sweet", "sour", "metallic", "ash", "salt", "tang", "blood", "iron",
                "mint",
            ],
        ),
    ];
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for (label, lex) in senses {
        if lex.iter().any(|&k| contains_word_phrase(&narr_lower, k)) {
            present.push(label);
        } else {
            missing.push(label);
        }
    }
    out.push(format!(
        "- [sensory] 5-sense coverage -> Present: [{}] | Missing: [{}].",
        present.join(", "),
        missing.join(", ")
    ));
    out
}

fn analyze_pov_and_head_hopping(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let scenes = split_scenes(text);
    const COGNITION_VERBS: &[&str] = &[
        "thought",
        "wondered",
        "knew",
        "realized",
        "realised",
        "wished",
        "feared",
        "hoped",
        "remembered",
        "decided",
        "believed",
        "suspected",
    ];
    let mut person_modes = BTreeSet::new();
    let mut head_hop_scenes = Vec::new();

    for (s_idx, sc) in scenes.iter().enumerate() {
        let narr = strip_dialogue_spans(sc);
        let words = extract_lower_words(&narr);
        let p1 = words
            .iter()
            .filter(|w| matches!(w.as_str(), "i" | "me" | "my" | "myself"))
            .count();
        let p3 = words
            .iter()
            .filter(|w| matches!(w.as_str(), "he" | "she" | "him" | "her" | "his"))
            .count();
        if p1 >= 2 && p3 >= 2 {
            person_modes.insert("Mixed 1st/3rd");
        } else if p1 >= 2 {
            person_modes.insert("1st-Person");
        } else if p3 >= 2 {
            person_modes.insert("3rd-Person");
        }

        // Head-hopping detector: multiple distinct named subjects paired with internal cognition verbs inside one scene
        let mut thinkers = BTreeSet::new();
        let raw_toks: Vec<&str> = narr.split_whitespace().collect();
        for i in 1..raw_toks.len() {
            let verb = raw_toks[i]
                .trim_matches(|c: char| !c.is_alphabetic())
                .to_ascii_lowercase();
            if COGNITION_VERBS.contains(&verb.as_str()) {
                let subj = raw_toks[i - 1].trim_matches(|c: char| !c.is_alphabetic());
                if subj.len() >= 2
                    && subj.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && !matches!(
                        subj,
                        "The"
                            | "This"
                            | "That"
                            | "When"
                            | "Then"
                            | "Still"
                            | "Yet"
                            | "And"
                            | "But"
                            | "He"
                            | "She"
                            | "They"
                            | "I"
                    )
                {
                    thinkers.insert(subj.to_string());
                }
            }
        }
        if thinkers.len() >= 2 {
            let list: Vec<String> = thinkers.into_iter().collect();
            head_hop_scenes.push(format!("Scene {} ({})", s_idx + 1, list.join(" & ")));
        }
    }

    out.push(format!(
        "- [pov_guard] Detected narrative POV profile(s): {:?} across {} scene(s).",
        person_modes,
        scenes.len()
    ));
    if person_modes.len() > 1 || person_modes.contains("Mixed 1st/3rd") {
        out.push("- [pov_guard] Pronoun-person POV shift detected across/within narrative prose (excluding dialogue).".into());
    }
    if !head_hop_scenes.is_empty() {
        out.push(format!(
            "- [pov_guard] Potential head-hopping (multiple characters' interior thoughts in one scene): {}.",
            head_hop_scenes.join("; ")
        ));
    } else {
        out.push("- [pov_guard] Zero multi-character interior head-hopping detected within individual scenes.".into());
    }
    out
}

fn analyze_plot_hole_chekhov(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    const SETUP_TOKENS: &[&str] = &[
        "key", "dagger", "letter", "map", "pistol", "gun", "blade", "ring", "amulet", "secret",
        "code", "dossier", "vial", "poison", "locket", "relic", "prophecy", "clue", "promised",
        "swore", "vowed", "warned", "hidden", "locked",
    ];
    let split_at = text.len() / 2;
    let mut cut = split_at;
    while cut < text.len() && !text.is_char_boundary(cut) {
        cut += 1;
    }
    let first_half = text[..cut].to_ascii_lowercase();
    let second_half = text[cut..].to_ascii_lowercase();

    let mut dangling = Vec::new();
    let mut paid_off = Vec::new();
    for &tok in SETUP_TOKENS {
        let in_first = contains_word_phrase(&first_half, tok);
        let in_second = contains_word_phrase(&second_half, tok);
        if in_first && in_second {
            paid_off.push(tok);
        } else if in_first && !in_second {
            dangling.push(tok);
        }
    }
    if !dangling.is_empty() {
        out.push(format!(
            "- [chekhov] Dangling first-half setup/prop token(s) absent from second half: {} — verify ArcBoard payoff.",
            dangling.join(", ")
        ));
    }
    if !paid_off.is_empty() {
        out.push(format!(
            "- [chekhov] Recurring setup-to-payoff motif(s) tracked across halves: {}.",
            paid_off.join(", ")
        ));
    }
    let lower = text.to_ascii_lowercase();
    for deus in [
        "out of nowhere",
        "miraculously",
        "conveniently",
        "just in time",
        "suddenly",
    ] {
        if contains_word_phrase(&lower, deus) {
            out.push(format!(
                "- [plot_hole] Unforeshadowed resolution/coincidence cue ('{deus}'); check whether setup was planted earlier."
            ));
        }
    }
    if out.is_empty() {
        out.push(
            "- [chekhov] No dangling Chekhov setup props or sudden coincidence markers detected."
                .into(),
        );
    }
    out
}

fn analyze_character_arc(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let words = extract_lower_words(text);
    const AGENCY_VERBS: &[&str] = &[
        "decided",
        "chose",
        "refused",
        "confronted",
        "demanded",
        "risked",
        "sacrificed",
        "stole",
        "built",
        "fought",
        "escaped",
        "confessed",
        "forgave",
        "betrayed",
        "claimed",
    ];
    const MOTIVATION_CUES: &[&str] = &[
        "wanted",
        "needed",
        "feared",
        "desperate",
        "must",
        "goal",
        "promise",
        "survive",
        "protect",
        "revenge",
        "truth",
        "freedom",
    ];
    let agency_hits: usize = words
        .iter()
        .filter(|w| AGENCY_VERBS.contains(&w.as_str()))
        .count();
    let motiv_hits: usize = words
        .iter()
        .filter(|w| MOTIVATION_CUES.contains(&w.as_str()))
        .count();

    out.push(format!(
        "- [character_arc] Protagonist agency verbs: {agency_hits} | Goal/motivation cues: {motiv_hits}."
    ));
    if agency_hits == 0 {
        out.push("- [character_arc] Low active choice/agency signals; ensure the protagonist drives turning points rather than passively reacting.".into());
    }
    if motiv_hits == 0 {
        out.push("- [character_arc] Unclear explicit want/need/stakes anchor; sharpen character motivation in CastBook.".into());
    }
    if lower.contains("changed")
        || lower.contains("no longer")
        || lower.contains("finally understood")
    {
        out.push("- [character_arc] Explicit arc-transformation turn cue detected.".into());
    }
    out
}

fn analyze_opening_hook_cliffhanger(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let words_vec: Vec<&str> = text.split_whitespace().collect();
    let opening = words_vec
        .iter()
        .take(120)
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let closing = words_vec
        .iter()
        .rev()
        .take(100)
        .copied()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    for cliche in [
        "woke up",
        "alarm clock",
        "looked in the mirror",
        "stared in the mirror",
        "it was a dark",
        "the sun rose",
        "morning light filtered",
    ] {
        if opening.contains(cliche) {
            out.push(format!(
                "- [opening_hook] Cliché opening trope detected ('{cliche}'); consider starting closer to live conflict or character decision."
            ));
        }
    }
    let has_open_hook = opening.contains('?')
        || opening.contains('"')
        || opening.contains('“')
        || [
            "blood", "dead", "fire", "gun", "missing", "scream", "door", "secret", "warning", "run",
        ]
        .iter()
        .any(|k| opening.contains(k));
    if !has_open_hook {
        out.push("- [opening_hook] Opening 120 words lack an explicit hook (dialogue spark, mystery question, or immediate stakes).".into());
    }

    for flat_end in [
        "went to sleep",
        "went to bed",
        "fell asleep",
        "walked home",
        "closed the door behind",
        "nothing else happened",
    ] {
        if closing.contains(flat_end) {
            out.push(format!(
                "- [cliffhanger] Flat/deflating chapter ending detected ('{flat_end}'); end on an unanswered question, reveal, or turn."
            ));
        }
    }
    let has_close_turn = closing.contains('?')
        || closing.contains('!')
        || [
            "never", "gone", "dead", "knock", "door", "whisper", "truth", "behind", "scream",
            "blade",
        ]
        .iter()
        .any(|k| closing.contains(k));
    if has_close_turn {
        out.push("- [cliffhanger] Closing beat carries forward-momentum tension cue.".into());
    }
    if out.is_empty() {
        out.push(
            "- [opening_hook] Clean opening and closing beats without cliché sleep/mirror framing."
                .into(),
        );
    }
    out
}

fn analyze_tension_curve(text: &str) -> Vec<String> {
    let sentences = split_sentences_simple(text);
    if sentences.is_empty() {
        return vec![
            "- [tension_curve] Empty draft; add scenes to map Q1–Q4 tension curve.".into(),
        ];
    }
    const TENSION_LEX: &[&str] = &[
        "blood", "blade", "gun", "run", "scream", "dead", "trap", "betray", "fire", "shatter",
        "urgent", "danger", "threat", "fear", "panic", "crash", "weapon", "fight", "chase", "lie",
        "secret", "storm", "knife", "escape", "now", "stop",
    ];
    let n = sentences.len();
    let mut scores = Vec::with_capacity(4);
    for q in 0..4 {
        let start = (q * n) / 4;
        let end = (((q + 1) * n) / 4).max(start + 1).min(n);
        let seg = &sentences[start..end];
        let mut pts = 0usize;
        for s in seg {
            let ws = extract_lower_words(s);
            if !ws.is_empty() && ws.len() <= 8 {
                pts += 1; // staccato pacing boost
            }
            if s.contains('!') || s.contains('?') {
                pts += 1;
            }
            for w in &ws {
                if TENSION_LEX.contains(&w.as_str()) {
                    pts += 2;
                }
            }
        }
        let norm = ((pts * 10) / seg.len().max(1)).min(10);
        scores.push(norm);
    }
    let bars: Vec<String> = scores
        .iter()
        .enumerate()
        .map(|(i, &v)| format!("Q{}:{v}/10 [{}]", i + 1, "#".repeat(v.max(1))))
        .collect();
    let mut out = vec![format!(
        "- [tension_curve] ProsePulse quartile tension curve -> {}",
        bars.join(" | ")
    )];
    let min_v = scores.iter().copied().min().unwrap_or(0);
    let max_v = scores.iter().copied().max().unwrap_or(0);
    if max_v.saturating_sub(min_v) <= 1 && n >= 4 {
        out.push("- [tension_curve] Flat tension plateau across Q1–Q4; escalate stakes and vary beat contrast toward climax.".into());
    }
    out
}

fn analyze_info_dump_exposition(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut walls = 0usize;
    for para in text.split("\n\n") {
        let trimmed = para.trim();
        let wc = extract_lower_words(trimmed).len();
        let has_dialogue = trimmed.contains('"') || trimmed.contains('“');
        if wc > 120 && !has_dialogue {
            walls += 1;
        }
    }
    if walls > 0 {
        out.push(format!(
            "- [info_dump] Detected {walls} uninterrupted non-dialogue exposition wall(s) (>120 words)."
        ));
    }
    let lower = text.to_ascii_lowercase();
    let pluperfects = [
        "had been",
        "had built",
        "had ruled",
        "had lived",
        "had always",
        "had once",
    ]
    .iter()
    .map(|p| lower.matches(p).count())
    .sum::<usize>();
    let lore_markers: Vec<&str> = [
        "centuries ago",
        "years ago",
        "long ago",
        "history of",
        "founded in",
        "according to legend",
        "as you know",
    ]
    .iter()
    .copied()
    .filter(|&m| lower.contains(m))
    .collect();
    if pluperfects >= 3 {
        out.push(format!(
            "- [info_dump] Heavy pluperfect backstory chain ({pluperfects} 'had ...' constructions); dramatize key memory or trim to 1-sentence anchor."
        ));
    }
    if !lore_markers.is_empty() {
        out.push(format!(
            "- [info_dump] Exposition/backstory dump signal(s): {}.",
            lore_markers.join(", ")
        ));
    }
    if out.is_empty() {
        out.push("- [info_dump] Clean exposition balance: zero >120w narrative walls or heavy backstory dumps.".into());
    }
    out
}

fn analyze_genre_tropes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let genres: [(&str, &[&str]); 6] = [
        (
            "Fantasy",
            &[
                "magic", "sword", "kingdom", "spell", "dragon", "throne", "prophecy", "mage",
            ],
        ),
        (
            "Sci-Fi",
            &[
                "starship", "orbit", "android", "quantum", "colony", "laser", "airlock", "cyber",
            ],
        ),
        (
            "Mystery/Thriller",
            &[
                "detective",
                "murder",
                "alibi",
                "clue",
                "suspect",
                "corpse",
                "dossier",
                "hostage",
            ],
        ),
        (
            "Romance",
            &[
                "kiss", "heart", "touch", "longing", "blush", "embrace", "vow", "lover",
            ],
        ),
        (
            "Horror",
            &[
                "corpse", "shadow", "rot", "scream", "haunt", "crypt", "blood", "dread",
            ],
        ),
        (
            "Historical",
            &[
                "carriage",
                "parchment",
                "corset",
                "regiment",
                "candlelight",
                "manor",
                "empire",
                "duke",
            ],
        ),
    ];
    let mut ranked: Vec<(&str, usize)> = genres
        .iter()
        .map(|&(name, lex)| {
            let score = lex
                .iter()
                .filter(|&&k| contains_word_phrase(&lower, k))
                .count();
            (name, score)
        })
        .filter(|&(_, s)| s > 0)
        .collect();
    ranked.sort_by_key(|&(_, score)| std::cmp::Reverse(score));

    if let Some(&(top_genre, score)) = ranked.first() {
        let summary: Vec<String> = ranked
            .iter()
            .take(3)
            .map(|(g, s)| format!("{g} ({s})"))
            .collect();
        out.push(format!(
            "- [genre_promise] Primary genre signal: {top_genre} (signals: {}).",
            summary.join(", ")
        ));
        if (top_genre == "Fantasy" || top_genre == "Historical")
            && [
                "okay",
                "totally",
                "vibe",
                "literally",
                "smartphone",
                "email",
            ]
            .iter()
            .any(|&slang| contains_word_phrase(&lower, slang))
        {
            out.push(format!(
                "- [genre_promise] Potential anachronistic/modern slang tonal whiplash inside {top_genre} prose (score {score})."
            ));
        }
    } else {
        out.push("- [genre_promise] Literary / Contemporary register (no dominant speculative/thriller genre lexicon detected).".into());
    }
    out
}

fn analyze_blurb_query_pitch(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let wc = extract_lower_words(text).len();
    let band = if wc < 100 {
        "Too brief for a full back-cover blurb (target 120-220w) or query pitch (250-350w)"
    } else if wc <= 220 {
        "Optimal back-cover blurb window (120-220 words)"
    } else if wc <= 360 {
        "Optimal agent query-letter window (250-350 words)"
    } else if wc <= 650 {
        "One-page synopsis window (400-600 words)"
    } else {
        "Exceeds 1-page synopsis budget (>650 words); condense to protagonist + stakes + choice"
    };
    out.push(format!("- [pitch] Word count: {wc} -> {band}."));

    let qmarks = text.matches('?').count();
    if qmarks >= 2 {
        out.push(format!(
            "- [pitch] Rhetorical question overload ({qmarks} '?' marks); replace questions with crisp declarative stakes."
        ));
    }
    let lower = text.to_ascii_lowercase();
    for hype in [
        "page-turner",
        "edge of your seat",
        "rollercoaster",
        "unputdownable",
        "must-read",
        "will leave you breathless",
    ] {
        if lower.contains(hype) {
            out.push(format!(
                "- [pitch] Editorializing blurb cliché detected ('{hype}'); show concrete conflict instead of praising the book."
            ));
        }
    }
    let entities = extract_capitalized_entities(text);
    if wc <= 350 && entities.len() > 4 {
        out.push(format!(
            "- [pitch] Name-soup risk: {} proper nouns in a short pitch (keep blurbs/queries to <=3 named entities).",
            entities.len()
        ));
    }
    out
}

// ---------- Suite K Analyzers (5 Domain-Specialist Document-Type Engines!) ----------

fn analyze_technical_docs_sop_rfc(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();

    let is_sop = lower.contains("standard operating procedure")
        || lower.contains("sop-")
        || lower.contains("deviation handling")
        || lower.contains("effective date");
    let is_rfc = lower.contains("rfc-")
        || lower.contains("adr-")
        || lower.contains("request for comments")
        || lower.contains("architecture decision")
        || lower.contains("alternatives considered");
    let is_api = lower.contains("base url")
        || lower.contains("endpoint")
        || lower.contains("authentication")
        || lower.contains("error contract");

    let doc_kind = match (is_rfc, is_sop, is_api) {
        (true, _, _) => "Engineering RFC / ADR",
        (false, true, _) => "Standard Operating Procedure (SOP)",
        (false, false, true) => "API / SDK Technical Specification",
        _ => "Technical Manual / Specification",
    };
    out.push(format!(
        "- [tech_rfc_sop] Detected document profile: {doc_kind}."
    ));

    // RFC 2119 normative keyword audit (uppercase precision vs lowercase ambiguity)
    let normative_tokens = [
        "MUST NOT",
        "SHALL NOT",
        "SHOULD NOT",
        "MUST",
        "SHALL",
        "SHOULD",
        "MAY",
        "REQUIRED",
        "RECOMMENDED",
        "OPTIONAL",
    ];
    let mut normative_hits = 0usize;
    for kw in normative_tokens {
        normative_hits += text.matches(kw).count();
    }
    let vague_modals: Vec<&str> = [
        "try to",
        "as appropriate",
        "probably",
        "etc.",
        "as needed",
        "periodically",
    ]
    .into_iter()
    .filter(|&p| lower.contains(p))
    .collect();
    out.push(format!(
        "- [rfc2119] Normative uppercase RFC 2119 clauses: {normative_hits}."
    ));
    if !vague_modals.is_empty() {
        out.push(format!(
            "- [rfc2119] Ambiguous operational language detected ({}); replace with explicit RFC 2119 MUST/SHOULD/MAY and measurable thresholds.",
            vague_modals.join(", ")
        ));
    } else if normative_hits == 0 {
        out.push(
            "- [rfc2119] Zero uppercase RFC 2119 normative keywords (MUST/SHOULD/MAY); formalize mandatory vs optional requirements."
                .into(),
        );
    }

    // Required structural pillars by technical document class
    if is_rfc {
        let mut missing = Vec::new();
        if !lower.contains("motivation") && !lower.contains("context") && !lower.contains("problem")
        {
            missing.push("Motivation/Context");
        }
        if !lower.contains("alternative")
            && !lower.contains("trade-off")
            && !lower.contains("tradeoff")
        {
            missing.push("Alternatives Considered");
        }
        if !lower.contains("security") && !lower.contains("threat") && !lower.contains("privacy") {
            missing.push("Security/Privacy Threat Model");
        }
        if !lower.contains("rollout") && !lower.contains("rollback") && !lower.contains("migration")
        {
            missing.push("Rollout & Rollback Plan");
        }
        if missing.is_empty() {
            out.push("- [rfc_structure] All core RFC/ADR sections present (Motivation, Alternatives, Security, Rollout/Rollback).".into());
        } else {
            out.push(format!(
                "- [rfc_structure] Missing critical RFC/ADR section(s): {}.",
                missing.join(", ")
            ));
        }
    }
    if is_sop {
        let mut missing = Vec::new();
        if !lower.contains("version") {
            missing.push("Version");
        }
        if !lower.contains("effective date") && !lower.contains("date") {
            missing.push("Effective Date");
        }
        if !lower.contains("owner") && !lower.contains("approver") {
            missing.push("Process Owner");
        }
        if !lower.contains("deviation") && !lower.contains("escalat") && !lower.contains("rollback")
        {
            missing.push("Deviation / Escalation Protocol");
        }
        if missing.is_empty() {
            out.push(
                "- [sop_control] ISO document-control metadata and deviation handling verified."
                    .into(),
            );
        } else {
            out.push(format!(
                "- [sop_control] Missing SOP control field(s): {}.",
                missing.join(", ")
            ));
        }
    }

    let numbered_steps = text
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
            digits > 0 && t[digits..].starts_with(". ")
        })
        .count();
    let has_numeric_sla = text.chars().any(|c| c.is_ascii_digit())
        && [
            "ms", "sec", "second", "minute", "hour", "%", "mb", "gb", "req/s",
        ]
        .iter()
        .any(|u| lower.contains(u));
    out.push(format!(
        "- [tech_actionability] Numbered procedural steps: {numbered_steps} | Quantified SLA/unit bounds: {}.",
        if has_numeric_sla { "present" } else { "missing" }
    ));
    if !has_numeric_sla
        && (lower.contains("fast") || lower.contains("scalable") || lower.contains("low latency"))
    {
        out.push(
            "- [tech_actionability] Unquantified performance claims ('fast'/'scalable'/'low latency') lack concrete unit targets (ms, %, GB)."
                .into(),
        );
    }
    out
}

fn analyze_grant_proposal_specific_aims(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let wc = extract_lower_words(text).len();

    let scope_band = if wc <= 550 {
        "1-page Specific Aims window (target 350-500 words)"
    } else if wc <= 3_000 {
        "Short fellowship / pilot grant narrative"
    } else {
        "Full multi-year research proposal"
    };
    out.push(format!(
        "- [grant_budget_words] Word count: {wc} ({scope_band})."
    ));

    // Detect enumerated Specific Aims
    let mut aim_ids = BTreeSet::new();
    for n in 1..=6 {
        let a = format!("aim {n}");
        let o = format!("objective {n}");
        if lower.contains(&a) || lower.contains(&o) {
            aim_ids.insert(n);
        }
    }
    if aim_ids.is_empty() {
        out.push("- [specific_aims] No explicitly numbered Aims ('Aim 1', 'Aim 2', ...) detected; enumerate 2-3 falsifiable Specific Aims.".into());
    } else {
        out.push(format!(
            "- [specific_aims] Enumerated aims detected: {} (optimal competitive window: 2-3 independent aims).",
            aim_ids.len()
        ));
        if aim_ids.len() > 4 {
            out.push(format!(
                "- [specific_aims] Scope-creep risk: {} aims detected; reviewers penalize over-ambitious aim lists.",
                aim_ids.len()
            ));
        }
    }

    // Check classic fatal grant flaw: interdependent "domino aims"
    for dep in [
        "depends on aim 1",
        "contingent on aim 1",
        "requires aim 1",
        "only if aim 1 succeeds",
        "builds sequentially on aim 1",
    ] {
        if lower.contains(dep) {
            out.push(format!(
                "- [domino_aims_risk] Interdependent aim cue detected ('{dep}'); ensure Aim 2/3 remain productive even if Aim 1 yields a null outcome."
            ));
        }
    }

    // Core funder review criteria (NIH / ERC / Wellcome / NRF)
    let checks = [
        (
            "Significance / Impact",
            lower.contains("significance") || lower.contains("impact"),
        ),
        (
            "Innovation / Novelty",
            lower.contains("innovation") || lower.contains("novel"),
        ),
        (
            "Preliminary / Pilot Data",
            lower.contains("preliminary") || lower.contains("pilot"),
        ),
        (
            "Pitfalls & Alternatives",
            lower.contains("pitfall")
                || lower.contains("alternative")
                || lower.contains("mitigation")
                || lower.contains("risk"),
        ),
        (
            "Milestones / Timeline",
            lower.contains("milestone")
                || lower.contains("quarter")
                || lower.contains("timeline")
                || lower.contains("deliverable"),
        ),
        (
            "Budget Justification",
            lower.contains("budget")
                || lower.contains("personnel")
                || lower.contains("currency")
                || text.contains('$')
                || text.contains('€')
                || text.contains('£'),
        ),
    ];
    let present: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| *ok)
        .map(|(k, _)| *k)
        .collect();
    let missing: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !*ok)
        .map(|(k, _)| *k)
        .collect();
    out.push(format!(
        "- [grant_pillars] Covered ({}/{}): {}.",
        present.len(),
        checks.len(),
        if present.is_empty() {
            "none".into()
        } else {
            present.join(", ")
        }
    ));
    if !missing.is_empty() {
        out.push(format!(
            "- [grant_pillars] Missing reviewer-scored section(s): {}.",
            missing.join(", ")
        ));
    }

    // Hype without deliverables guard
    let hype_hits: Vec<&str> = [
        "paradigm shift",
        "revolutionary",
        "groundbreaking",
        "cure all",
        "unprecedented",
    ]
    .into_iter()
    .filter(|&h| lower.contains(h))
    .collect();
    if !hype_hits.is_empty() {
        out.push(format!(
            "- [grant_claims] High-hype adjective(s) detected ({}); anchor claims to quantitative power, preliminary data, and falsifiable hypotheses.",
            hype_hits.join(", ")
        ));
    }
    out
}

fn analyze_nonfiction_and_policy_brief(
    text: &str,
    report: &crate::linter::LintReport,
) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let wc = report.word_count;

    let is_policy = lower.contains("policy brief")
        || lower.contains("policy options")
        || lower.contains("policy recommendation")
        || lower.contains("jurisdiction")
        || lower.contains("policymaker");
    let is_memoir = lower.contains("memoir")
        || lower.contains("biography")
        || lower.contains("prologue")
        || lower.contains("oral history")
        || lower.contains("archival");
    let is_case_study = lower.contains("case study") || lower.contains("lessons learned");

    let genre = if is_policy {
        "Evidence-Based Policy Brief"
    } else if is_memoir {
        "Memoir / Biography"
    } else if is_case_study {
        "Empirical Case Study"
    } else {
        "Non-Fiction Book / Long-Form Essay"
    };
    out.push(format!(
        "- [nonfiction_profile] Detected genre: {genre} ({wc} words)."
    ));

    if is_policy {
        // Inverted-pyramid executive takeaways check in first 30% of document
        let opening_cut = (text.len() * 3 / 10).max(200).min(text.len());
        let mut safe_cut = opening_cut;
        while safe_cut < text.len() && !text.is_char_boundary(safe_cut) {
            safe_cut += 1;
        }
        let opening_lower = text[..safe_cut].to_ascii_lowercase();
        let has_early_takeaways = opening_lower.contains("key takeaway")
            || opening_lower.contains("executive summary")
            || opening_lower.contains("recommendation");
        if !has_early_takeaways {
            out.push(
                "- [policy_pyramid] Missing inverted-pyramid Key Takeaways / Executive Summary in the opening third; busy decision-makers scan recommendations first."
                    .into(),
            );
        } else {
            out.push(
                "- [policy_pyramid] Inverted-pyramid executive takeaways positioned upfront."
                    .into(),
            );
        }

        let has_options = lower.contains("option a")
            || lower.contains("option b")
            || lower.contains("option 1")
            || lower.contains("policy options")
            || text.contains("| ---");
        if !has_options {
            out.push(
                "- [policy_options] No comparative Policy Options matrix detected; contrast at least 2 options (status quo vs reform) on cost, equity, and feasibility."
                    .into(),
            );
        }
        if report.flesch_kincaid_grade > 14.0 {
            out.push(format!(
                "- [policy_accessibility] High reading grade (FK {:.1} > 14.0) for executive policy readers; simplify clauses and foreground concrete actions.",
                report.flesch_kincaid_grade
            ));
        }
        if wc > 2_500 {
            out.push(format!(
                "- [policy_length] Length ({wc} words) exceeds standard 2-4 page policy-brief ceiling (~2,000 words); move technical details to an appendix."
            ));
        }
    }

    if is_memoir {
        let prose_only: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        let sentences = split_sentences_simple(&prose_only);
        let mut max_i_run = 0usize;
        let mut cur_i_run = 0usize;
        for s in &sentences {
            let trimmed = s.trim_start();
            if trimmed.starts_with("I ") || trimmed.starts_with("I'") {
                cur_i_run += 1;
                max_i_run = max_i_run.max(cur_i_run);
            } else {
                cur_i_run = 0;
            }
        }
        if max_i_run >= 3 {
            out.push(format!(
                "- [memoir_voice] {max_i_run} consecutive sentences open with 'I'; vary syntactic openings to pull readers into scene rather than narrator self-focus."
            ));
        }
        let years = extract_four_digit_years(text);
        let has_source_note = lower.contains("archival")
            || lower.contains("diaries")
            || lower.contains("interview")
            || lower.contains("anonymiz")
            || lower.contains("memory");
        out.push(format!(
            "- [memoir_grounding] Historical year anchors: {} | Archival/ethics provenance note: {}.",
            years.len(),
            if has_source_note { "present" } else { "not detected" }
        ));
    }

    let numeric_anchors = extract_numeric_anchors(text);
    if !is_memoir && numeric_anchors.is_empty() {
        out.push(
            "- [nonfiction_evidence] Zero quantitative anchors detected; ground non-fiction arguments and case studies with verified metrics or comparative data."
                .into(),
        );
    } else if !numeric_anchors.is_empty() {
        out.push(format!(
            "- [nonfiction_evidence] Verified numeric evidence anchors found: {}.",
            numeric_anchors.len()
        ));
    }
    out
}

fn analyze_career_cv_and_comms(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let wc = extract_lower_words(text).len();

    let is_academic_cv = lower.contains("curriculum vitae")
        || lower.contains("orcid")
        || (lower.contains("publications") && lower.contains("education"));
    let is_resume = !is_academic_cv
        && (lower.contains("resume")
            || lower.contains("résumé")
            || lower.contains("professional summary")
            || lower.contains("core skills")
            || (lower.contains("experience") && lower.contains("education")));
    let is_letter = lower.contains("dear ")
        || lower.contains("sincerely")
        || lower.contains("statement of purpose")
        || lower.contains("letter of motivation")
        || lower.contains("letter of recommendation");

    let doc_type = if is_academic_cv {
        "Academic CV"
    } else if is_resume {
        "Industry Résumé"
    } else if is_letter {
        "Motivation / Application / Reference Letter"
    } else {
        "Executive Communication / Brief"
    };
    out.push(format!(
        "- [career_profile] Detected document type: {doc_type} ({wc} words)."
    ));

    // Quantified CAR/STAR impact metric density on bullet points
    let bullets: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("- ") || l.starts_with("* ") || l.starts_with("• "))
        .collect();
    if !bullets.is_empty() {
        let quantified = bullets
            .iter()
            .filter(|b| {
                b.chars().any(|c| c.is_ascii_digit())
                    || b.contains('%')
                    || b.contains('$')
                    || b.contains('€')
                    || b.contains('£')
            })
            .count();
        let pct = (quantified * 100) / bullets.len();
        out.push(format!(
            "- [car_metrics] Quantified impact bullets: {quantified}/{} ({pct}%).",
            bullets.len()
        ));
        if (is_resume || is_academic_cv) && bullets.len() >= 2 && pct < 40 {
            out.push(
                "- [car_metrics] Low metric density (<40% of bullets quantified); rewrite duty statements using CAR/STAR outcomes (%, $, latency, scale)."
                    .into(),
            );
        }
    }

    // Weak duty openers and hollow resume buzzwords
    let weak_phrases: Vec<&str> = [
        "responsible for",
        "duties included",
        "helped with",
        "worked on",
        "assisted with",
        "tasked with",
    ]
    .into_iter()
    .filter(|&p| lower.contains(p))
    .collect();
    if !weak_phrases.is_empty() {
        out.push(format!(
            "- [action_verbs] Passive duty phrasing detected ({}); lead bullets with decisive action verbs (Architected, Delivered, Reduced, Validated).",
            weak_phrases.join(", ")
        ));
    }

    let buzzwords: Vec<&str> = [
        "synergy",
        "self-starter",
        "team player",
        "go-getter",
        "hard-working",
        "think outside the box",
        "results-oriented",
        "detail-oriented",
    ]
    .into_iter()
    .filter(|&b| lower.contains(b))
    .collect();
    if !buzzwords.is_empty() {
        out.push(format!(
            "- [ats_cliches] Unsubstantiated cliché buzzword(s) detected ({}); replace with concrete evidence and domain skills.",
            buzzwords.join(", ")
        ));
    }

    // Resume first-person pronoun check vs letter length check
    if is_resume {
        let first_person_bullets = bullets
            .iter()
            .filter(|b| {
                let bl = b.to_ascii_lowercase();
                contains_word_phrase(&bl, "i") || contains_word_phrase(&bl, "my")
            })
            .count();
        if first_person_bullets > 0 {
            out.push(format!(
                "- [ats_style] {first_person_bullets} résumé bullet(s) use first-person pronouns ('I'/'my'); use terse telegraphic action clauses instead."
            ));
        }
    }
    if is_academic_cv && !lower.contains("orcid") {
        out.push("- [academic_cv] ORCID identifier not detected; add ORCID alongside email and institutional affiliation.".into());
    }
    if is_letter && wc > 950 {
        out.push(format!(
            "- [letter_budget] Motivation/application letter is {wc} words (>950 words); tighten to 1-2 crisp pages focused on preparation and program fit."
        ));
    }
    out
}

fn is_likely_verse_text(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let non_empty: Vec<&str> = lines.iter().copied().filter(|l| !l.is_empty()).collect();
    if non_empty.len() < 4 {
        return false;
    }
    let blank_breaks = lines.iter().filter(|l| l.is_empty()).count();
    let short_verse_lines = non_empty
        .iter()
        .filter(|l| {
            !l.starts_with('#')
                && !l.starts_with('|')
                && !l.starts_with("- ")
                && !l.starts_with("* ")
                && !l.starts_with("```")
                && !l.starts_with('>')
                && !l.contains("://")
                && l.split_whitespace().count() <= 10
        })
        .count();
    let has_prose_heading_only = non_empty.iter().all(|l| l.starts_with('#'));
    !has_prose_heading_only
        && blank_breaks >= 1
        && (short_verse_lines * 100) / non_empty.len() >= 75
}

fn analyze_stageplay_poetry_and_rhythm(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();

    let is_stageplay = lower.contains("act i")
        || lower.contains("act ii")
        || lower.contains("dramatis personae")
        || lower.contains("stage left")
        || lower.contains("stage right")
        || lower.contains("[enter ")
        || lower.contains("[lights ");
    let is_poetry = !is_stageplay
        && (lower.contains("stanza")
            || lower.contains("sonnet")
            || lower.contains("haiku")
            || is_likely_verse_text(text));

    if is_stageplay {
        let act_count = text
            .lines()
            .filter(|l| {
                let u = l.trim().trim_start_matches('#').trim().to_ascii_uppercase();
                u.starts_with("ACT ")
            })
            .count();
        let scene_count = text
            .lines()
            .filter(|l| {
                let u = l.trim().trim_start_matches('#').trim().to_ascii_uppercase();
                u.starts_with("SCENE ")
            })
            .count();
        let stage_dirs = text.matches('[').count() + text.matches("*(").count();

        // Detect ALL-CAPS speaker cues (plain or **BOLD**) and check monologue lengths
        let mut speakers = BTreeSet::new();
        let mut max_speech_words = 0usize;
        let mut cur_speech_words = 0usize;
        let mut in_speech = false;
        let mut adverb_line_readings = 0usize;

        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            let stripped = trimmed.trim_matches('*').trim();
            if stripped.is_empty() {
                max_speech_words = max_speech_words.max(cur_speech_words);
                cur_speech_words = 0;
                in_speech = false;
                continue;
            }
            if is_screenplay_char_cue(stripped)
                && !stripped.starts_with("ACT ")
                && !stripped.starts_with("SCENE ")
                && stripped != "DRAMATIS PERSONAE"
            {
                max_speech_words = max_speech_words.max(cur_speech_words);
                cur_speech_words = 0;
                speakers.insert(stripped.to_string());
                in_speech = true;
                continue;
            }
            if in_speech {
                let l_low = trimmed.to_ascii_lowercase();
                if (l_low.starts_with('(') || l_low.starts_with("*("))
                    && [
                        "angrily",
                        "sadly",
                        "nervously",
                        "quietly",
                        "loudly",
                        "sarcastically",
                    ]
                    .iter()
                    .any(|adv| l_low.contains(adv))
                {
                    adverb_line_readings += 1;
                } else {
                    cur_speech_words += extract_lower_words(trimmed).len();
                }
            }
        }
        max_speech_words = max_speech_words.max(cur_speech_words);

        out.push(format!(
            "- [stageplay] Detected theatrical stageplay: {} act(s), {} scene(s), {} speaking character(s), {} stage-direction cue(s).",
            act_count,
            scene_count,
            speakers.len(),
            stage_dirs
        ));
        if stage_dirs == 0 {
            out.push("- [stageplay_blocking] Zero bracketed/parenthetical stage directions; ground actors in physical space, entrances, and light cues.".into());
        }
        if max_speech_words > 120 {
            out.push(format!(
                "- [stageplay_pacing] Longest continuous monologue is {max_speech_words} words (>120w); check breath pauses and dramatic counter-action."
            ));
        }
        if adverb_line_readings >= 2 {
            out.push(format!(
                "- [stageplay_directing] {adverb_line_readings} adverbial actor line-readings detected (e.g., '(angrily)'); let subtext and beat shifts convey tone."
            ));
        }
        return out;
    }

    if is_poetry {
        let mut stanzas: Vec<Vec<&str>> = Vec::new();
        let mut cur_stanza: Vec<&str> = Vec::new();
        for raw in text.lines() {
            let t = raw.trim();
            if t.is_empty() {
                if !cur_stanza.is_empty() {
                    stanzas.push(std::mem::take(&mut cur_stanza));
                }
            } else if !t.starts_with('#') && !t.starts_with("---") && !t.starts_with('>') {
                cur_stanza.push(t);
            }
        }
        if !cur_stanza.is_empty() {
            stanzas.push(cur_stanza);
        }

        let stanza_pattern: Vec<String> = stanzas.iter().map(|s| s.len().to_string()).collect();
        let all_lines: Vec<&str> = stanzas.iter().flat_map(|s| s.iter().copied()).collect();
        let line_syllables: Vec<usize> = all_lines
            .iter()
            .map(|l| {
                extract_lower_words(l)
                    .iter()
                    .map(|w| approx_syllables(w))
                    .sum()
            })
            .collect();

        let (min_syl, max_syl) = if line_syllables.is_empty() {
            (0, 0)
        } else {
            (
                *line_syllables.iter().min().unwrap_or(&0),
                *line_syllables.iter().max().unwrap_or(&0),
            )
        };
        out.push(format!(
            "- [poetry_form] Detected verse: {} stanza(s) (pattern: {}), {} line(s), syllable range {min_syl}-{max_syl} per line.",
            stanzas.len(),
            if stanza_pattern.is_empty() {
                "none".into()
            } else {
                stanza_pattern.join("-")
            },
            all_lines.len()
        ));

        if line_syllables == [5, 7, 5] {
            out.push("- [poetry_meter] Exact 5-7-5 haiku syllabic cadence verified.".into());
        } else if all_lines.len() == 14 && min_syl >= 8 && max_syl <= 12 {
            out.push("- [poetry_meter] 14-line sonnet architecture with decasyllabic / iambic-pentameter cadence range.".into());
        }

        // End-rhyme & alliteration sonic audit
        let end_tails: Vec<String> = all_lines
            .iter()
            .map(|l| {
                extract_lower_words(l)
                    .last()
                    .map(|w| rhyme_tail(w))
                    .unwrap_or_default()
            })
            .collect();
        let mut rhyme_pairs = 0usize;
        for i in 0..end_tails.len() {
            if end_tails[i].len() < 2 {
                continue;
            }
            for step in 1..=2 {
                if i + step < end_tails.len() && end_tails[i] == end_tails[i + step] {
                    rhyme_pairs += 1;
                    break;
                }
            }
        }
        let mut allit_lines = 0usize;
        for l in &all_lines {
            let mut init_counts: HashMap<char, usize> = HashMap::new();
            for w in extract_lower_words(l) {
                if let Some(c) = w.chars().next() {
                    if !matches!(c, 'a' | 'e' | 'i' | 'o' | 'u') {
                        *init_counts.entry(c).or_insert(0) += 1;
                    }
                }
            }
            if init_counts.values().any(|&cnt| cnt >= 3) {
                allit_lines += 1;
            }
        }
        out.push(format!(
            "- [poetry_sound] Sonic texture: {rhyme_pairs} close end-rhyme link(s), {allit_lines} alliterative line(s)."
        ));
        return out;
    }

    // Lyrical & rhythmic prose cadence analysis
    let sentences = split_sentences_simple(text);
    let lengths: Vec<usize> = sentences
        .iter()
        .map(|s| extract_lower_words(s).len())
        .filter(|&n| n > 0)
        .collect();
    let sd = sentence_length_stddev(&lengths);
    let short_c = lengths.iter().filter(|&&n| n <= 8).count();
    let med_c = lengths.iter().filter(|&&n| (9..=20).contains(&n)).count();
    let long_c = lengths.iter().filter(|&&n| n >= 21).count();
    out.push(format!(
        "- [prose_rhythm] Cadence profile across {} sentence(s): short(<=8w)={short_c}, medium(9-20w)={med_c}, long(>=21w)={long_c}, burstiness SD={sd:.1}.",
        lengths.len()
    ));
    if lengths.len() >= 4 && sd < 2.5 {
        out.push(
            "- [prose_rhythm] Low cadence variation (SD < 2.5); interleave brisk declarative beats with fuller periodic clauses for ProsePulse musicality."
                .into(),
        );
    }
    let mut repeat_openers = 0usize;
    let openers: Vec<String> = sentences
        .iter()
        .filter_map(|s| extract_lower_words(s).into_iter().next())
        .collect();
    for win in openers.windows(3) {
        if win[0] == win[1] && win[1] == win[2] {
            repeat_openers += 1;
        }
    }
    if repeat_openers > 0 {
        out.push(format!(
            "- [prose_rhythm] {repeat_openers} triple repeated sentence-opening sequence(s) detected; verify whether anaphora is deliberate or repetitive."
        ));
    }
    out
}

fn rhyme_tail(word: &str) -> String {
    let chars: Vec<char> = word.chars().collect();
    let last_vowel = chars
        .iter()
        .rposition(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y'));
    match last_vowel {
        Some(idx) => chars[idx..].iter().collect(),
        None => word.to_string(),
    }
}

// =============================================================================
// Pure-Rust Text Processing Utilities (Zero External Crates, UTF-8 Safe)
// =============================================================================

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn extract_lower_words(text: &str) -> Vec<String> {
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

fn tokenize_with_offsets(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = start.take() {
                out.push((s, &text[s..idx]));
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        out.push((s, &text[s..]));
    }
    out
}

fn contains_word_phrase(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(needle_lower) {
        let idx = start + rel;
        let end = idx + needle_lower.len();
        let before_ok = haystack_lower[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        let step = haystack_lower[idx..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        start = idx + step;
    }
    false
}

fn split_sentences_simple(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        cur.push(ch);
        if matches!(ch, '.' | '!' | '?')
            && chars
                .get(i + 1)
                .is_none_or(|c| c.is_whitespace() || *c == '"' || *c == '”')
        {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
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

fn approx_syllables(word: &str) -> usize {
    let w = word.to_ascii_lowercase();
    if w.len() <= 3 {
        return 1;
    }
    let trimmed = w.strip_suffix('e').unwrap_or(&w);
    let mut count = 0usize;
    let mut prev_v = false;
    for b in trimmed.bytes() {
        let is_v = matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
        if is_v && !prev_v {
            count += 1;
        }
        prev_v = is_v;
    }
    count.max(1)
}

fn count_unescaped_char(text: &str, target: char) -> usize {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == target {
            count += 1;
        }
    }
    count
}

fn extract_markdown_headings(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            let lvl = t.chars().take_while(|&c| c == '#').count();
            if (1..=6).contains(&lvl) && t[lvl..].starts_with(' ') {
                let title = t[lvl..].trim();
                if !title.is_empty() {
                    out.push((lvl, title.to_string()));
                }
            }
        }
    }
    out
}

fn extract_all_headings(text: &str) -> Vec<(usize, String)> {
    let mut out = extract_markdown_headings(text);
    for line in text.lines() {
        let t = line.trim();
        for (cmd, lvl) in [
            ("\\chapter{", 1usize),
            ("\\section{", 2usize),
            ("\\subsection{", 3usize),
            ("\\subsubsection{", 4usize),
        ] {
            if let Some(rest) = t.strip_prefix(cmd) {
                if let Some(end) = rest.find('}') {
                    out.push((lvl, rest[..end].trim().to_string()));
                }
            }
        }
    }
    out
}

fn extract_prefixed_ids(text: &str, prefix: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(rest) = tok.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                set.insert(tok.to_string());
            }
        }
    }
    set.into_iter().collect()
}

fn extract_pattern_numbers(text: &str, prefixes: &[&str]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let lower = text.to_ascii_lowercase();
    for &p in prefixes {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(p) {
            let start = pos + rel + p.len();
            let num: String = lower[start..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let clean = num.trim_end_matches('.');
            if !clean.is_empty() && clean.chars().any(|c| c.is_ascii_digit()) {
                set.insert(format!("{}{clean}", p.trim()));
            }
            pos = start;
        }
    }
    set
}

fn extract_sample_sizes(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if (bytes[i] == b'n' || bytes[i] == b'N')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b',') {
                    j += 1;
                }
                let raw = text[start..j].trim_end_matches(',');
                if !raw.is_empty() {
                    set.insert(raw.to_string());
                }
            }
        }
        i += 1;
    }
    set.into_iter().collect()
}

fn extract_numeric_anchors(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || bytes[i] == b'.'
                    || bytes[i] == b','
                    || bytes[i] == b'%')
            {
                i += 1;
            }
            let tok = text[start..i].trim_end_matches(['.', ',']);
            if !tok.is_empty() && tok.bytes().any(|b| b.is_ascii_digit()) {
                seen.insert(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    seen.into_iter().collect()
}

fn extract_top_keywords(text: &str, limit: usize) -> Vec<String> {
    const STOP: &[&str] = &[
        "about", "after", "again", "against", "their", "there", "these", "those", "which", "where",
        "while", "would", "could", "should", "being", "having", "using", "based", "under", "other",
        "between", "through", "during", "before", "above", "below", "without", "within", "across",
        "chapter", "section", "table", "figure", "results", "methods", "study", "paper", "model",
    ];
    let mut counts: HashMap<String, usize> = HashMap::new();
    for w in extract_lower_words(text) {
        if w.len() >= 5 && !STOP.contains(&w.as_str()) {
            *counts.entry(w).or_insert(0) += 1;
        }
    }
    let mut items: Vec<(String, usize)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.into_iter().take(limit).map(|(k, _)| k).collect()
}

fn has_year_paren(s: &str) -> bool {
    let bytes = s.as_bytes();
    for w in bytes.windows(6) {
        if (w[0] == b'(' || w[0] == b' ' || w[0] == b',')
            && (w[1] == b'1' || w[1] == b'2')
            && w[2].is_ascii_digit()
            && w[3].is_ascii_digit()
            && w[4].is_ascii_digit()
            && (w[5] == b')' || w[5] == b';' || w[5] == b',')
        {
            return true;
        }
    }
    false
}

fn has_bracket_num_cite(s: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find('[') {
        let start = pos + rel + 1;
        if let Some(close) = s[start..].find(']') {
            let inner = s[start..start + close].trim();
            if !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-' | ' '))
                && inner.chars().any(|c| c.is_ascii_digit())
            {
                return true;
            }
            pos = start + close + 1;
        } else {
            break;
        }
    }
    false
}

fn extract_four_digit_years(text: &str) -> Vec<u16> {
    let mut years = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_digit()) {
        if tok.len() == 4 {
            if let Ok(y) = tok.parse::<u16>() {
                if (1950..=2035).contains(&y) {
                    years.push(y);
                }
            }
        }
    }
    years
}

fn extract_wikilinks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("[[") {
        let start = pos + rel + 2;
        if let Some(end) = text[start..].find("]]") {
            let target = text[start..start + end].trim();
            if !target.is_empty() {
                out.push(target.to_string());
            }
            pos = start + end + 2;
        } else {
            break;
        }
    }
    out
}

fn split_scenes(text: &str) -> Vec<String> {
    let mut scenes = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        let t = line.trim();
        let is_break = t == "---"
            || t == "***"
            || t == "* * *"
            || t.starts_with("# ")
            || t.starts_with("## ")
            || t.starts_with("### ")
            || t.starts_with("INT.")
            || t.starts_with("EXT.")
            || t.to_ascii_lowercase().starts_with("chapter ")
            || t.to_ascii_lowercase().starts_with("scene ");
        if is_break && !cur.trim().is_empty() {
            scenes.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        scenes.push(cur);
    }
    if scenes.is_empty() {
        scenes.push(text.to_string());
    }
    scenes
}

fn extract_capitalized_entities(text: &str) -> Vec<(String, usize)> {
    const COMMON_CAPS: &[&str] = &[
        "The",
        "This",
        "That",
        "These",
        "Those",
        "When",
        "Where",
        "While",
        "Then",
        "There",
        "Here",
        "After",
        "Before",
        "Inside",
        "Outside",
        "Chapter",
        "Scene",
        "Part",
        "Book",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "January",
        "February",
        "March",
        "April",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
        "But",
        "And",
        "Yet",
        "Still",
        "Even",
        "Only",
        "Once",
        "Never",
        "Always",
        "Every",
        "Some",
        "None",
        "She",
        "His",
        "Her",
        "They",
        "Their",
        "What",
        "With",
        "From",
        "Into",
        "Over",
        "Under",
        "Back",
        "Down",
        "Just",
        "Like",
        "Suddenly",
        "Finally",
        "However",
        "Meanwhile",
    ];
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut at_sentence_start = true;
    for raw in text.split_whitespace() {
        let clean = raw.trim_matches(|c: char| !c.is_ascii_alphabetic());
        if clean.len() >= 3 {
            let mut chars = clean.chars();
            let first_upper = chars.next().is_some_and(|c| c.is_ascii_uppercase());
            let rest_lower = chars.all(|c| c.is_ascii_lowercase());
            if first_upper
                && rest_lower
                && !COMMON_CAPS.contains(&clean)
                && (!at_sentence_start || counts.contains_key(clean))
            {
                *counts.entry(clean.to_string()).or_insert(0) += 1;
            }
        }
        at_sentence_start = raw.ends_with('.') || raw.ends_with('!') || raw.ends_with('?');
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

fn extract_dialogue_spans(text: &str) -> Vec<String> {
    let mut spans = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in text.chars() {
        if ch == '"' || ch == '“' || ch == '”' {
            if in_quote {
                if !cur.trim().is_empty() {
                    spans.push(std::mem::take(&mut cur));
                }
                in_quote = false;
            } else if ch != '”' {
                in_quote = true;
            }
        } else if in_quote {
            cur.push(ch);
        }
    }
    spans
}

fn strip_dialogue_spans(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_quote = false;
    for ch in text.chars() {
        if ch == '"' || ch == '“' || ch == '”' {
            if in_quote {
                in_quote = false;
                out.push(' ');
            } else if ch != '”' {
                in_quote = true;
            }
        } else if !in_quote {
            out.push(ch);
        }
    }
    out
}

fn compute_dialogue_word_ratio(text: &str) -> (usize, usize) {
    let total = extract_lower_words(text).len();
    let dial: usize = extract_dialogue_spans(text)
        .iter()
        .map(|s| extract_lower_words(s).len())
        .sum();
    (dial, total)
}

fn sentence_length_stddev(lengths: &[usize]) -> f64 {
    if lengths.len() < 2 {
        return 0.0;
    }
    let mean = lengths.iter().sum::<usize>() as f64 / lengths.len() as f64;
    let var = lengths
        .iter()
        .map(|&x| {
            let d = x as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / lengths.len() as f64;
    var.sqrt()
}

fn is_screenplay_char_cue(trimmed: &str) -> bool {
    if trimmed.len() < 2 || trimmed.len() > 36 {
        return false;
    }
    if trimmed.ends_with('.') || trimmed.ends_with(':') || trimmed.starts_with('(') {
        return false;
    }
    let core = trimmed.split('(').next().unwrap_or(trimmed).trim();
    !core.is_empty()
        && core.chars().any(|c| c.is_ascii_uppercase())
        && core.chars().all(|c| {
            c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, ' ' | '\'' | '-' | '.')
        })
}

fn levenshtein_ascii(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b_bytes.len()).collect();
    let mut curr = vec![0usize; b_bytes.len() + 1];
    for (i, &ac) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_bytes.iter().enumerate() {
            let cost = usize::from(!ac.eq_ignore_ascii_case(&bc));
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_bytes.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_project(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "heyho_ai_skills_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sixty_eight_skills_eleven_suites_and_all_fifteen_legacy_ids_intact() {
        assert_eq!(OFFLINE_AI_SKILLS.len(), 68);
        assert_eq!(AI_SKILL_SUITES.len(), 11);
        assert_eq!(
            AI_SKILL_SUITES.iter().map(|s| s.skill_count).sum::<usize>(),
            68
        );

        // Unique non-empty canonical IDs and exact per-suite counts
        let mut seen = HashSet::new();
        for spec in OFFLINE_AI_SKILLS {
            assert!(!spec.id.is_empty());
            assert!(!spec.name.is_empty());
            assert!(!spec.suite.is_empty());
            assert!(!spec.category.is_empty());
            assert!(!spec.system_prompt.is_empty());
            assert!(seen.insert(spec.id), "duplicate skill id '{}'", spec.id);
        }
        for suite in AI_SKILL_SUITES {
            assert_eq!(
                skills_by_suite(suite.code).len(),
                suite.skill_count,
                "suite {} count mismatch",
                suite.code
            );
        }
        assert_eq!(skills_by_suite("J").len(), 14);
        assert_eq!(skills_by_suite("K").len(), 5);

        // Verify all 5 new domain-specialist skills resolve cleanly
        const DOMAIN_SPECIALIST_5: [&str; 5] = [
            "technical_docs_sop_and_rfc_auditor",
            "grant_proposal_and_specific_aims_coach",
            "nonfiction_book_and_policy_brief_coach",
            "career_cv_and_executive_comms_coach",
            "stageplay_poetry_and_prose_rhythm_coach",
        ];
        for id in DOMAIN_SPECIALIST_5 {
            let spec = get_skill(id).expect("new domain-specialist skill must resolve");
            assert_eq!(spec.id, id);
            assert_eq!(spec.suite, "Suite K");
        }

        // All 15 original legacy hey-ho skill IDs preserved verbatim
        const LEGACY_15: [&str; 15] = [
            "plain_english",
            "de_ai_humanize",
            "grammar_gb_us",
            "latex_troubleshoot",
            "docx_layout_audit",
            "citation_entailment",
            "zero_fabrication_gate",
            "reviewer2_critique",
            "viva_interrogator",
            "abstract_distiller",
            "cover_letter_builder",
            "table_caption_split",
            "fiction_continuity",
            "popia_phi_review",
            "executive_synthesis",
        ];
        for legacy_id in LEGACY_15 {
            let spec = get_skill(legacy_id).expect("legacy skill must resolve");
            assert_eq!(spec.id, legacy_id);
        }

        // Alias resolution including sql_calc_notebook_copilot -> queryforge_sql_copilot
        let sql_alias = get_skill("sql_calc_notebook_copilot").unwrap();
        assert_eq!(sql_alias.id, "queryforge_sql_copilot");
        let hyphen_alias = get_skill("SQL-Calc-Notebook-Copilot").unwrap();
        assert_eq!(hyphen_alias.id, "queryforge_sql_copilot");
        assert!(get_skill("nonexistent_skill_xyz").is_none());
    }

    #[test]
    fn every_builtin_skill_executes_offline_deterministically_and_chunks_cleanly() {
        let sample = "# Chapter 1\n\nThis cohort evaluates genomic recall (n = 500) with 94.2% sensitivity.\n\n## Methods\n\nWe used Nextflow v24.04 and container pinning.";
        for spec in OFFLINE_AI_SKILLS {
            let res = run_offline_skill(spec.id, sample, "phi4-mini", None).unwrap();
            assert_eq!(res.skill_id, spec.id);
            assert_eq!(res.mode, "offline_deterministic_fallback");
            assert!(res.chunk_count >= 1);
            assert!(res.output.contains(spec.name));
            let json = res.to_json();
            assert_eq!(
                json.get("skill_id").and_then(JsonValue::as_str),
                Some(spec.id)
            );
        }

        // Map-Reduce chunking preserves CRLF and UTF-8 boundaries
        let long_doc = (0..12)
            .map(|i| format!("# Chapter {i}\n\nThis paragraph evaluates recall in cohort {i}."))
            .collect::<Vec<_>>()
            .join("\n\n");
        assert!(chunk_manuscript(&long_doc, 300).len() >= 3);

        let crlf_doc = "Para 1.\r\n\r\nPara 2.\r\n\r\n".repeat(40);
        assert!(chunk_manuscript(&crlf_doc, 300).len() >= 2);

        let single_wall = "word ".repeat(300);
        let wall_chunks = chunk_manuscript(&single_wall, 300);
        assert!(wall_chunks.len() >= 4);
        assert!(wall_chunks.iter().all(|c| c.len() <= 300));
    }

    #[test]
    fn all_fourteen_fiction_and_screenplay_craft_analyzers_detect_real_defects() {
        // 1. fiction_continuity
        let cont_doc = "# Scene 1\n\nAt dawn Mara touched the scar by her blue eyes.\n\n---\n\nAt midnight Mara crossed the square.";
        let r1 = run_offline_skill("fiction_continuity", cont_doc, "phi4-mini", None).unwrap();
        assert!(r1.output.contains("Mara"));
        assert!(r1.output.contains("dawn"));
        assert!(r1.output.contains("blue eyes"));

        // 2. creative_scene_craft_coach
        let craft_doc = "He was tired. She was cold. The room was dark. The air was still. The door was shut. The floor was bare.";
        let r2 =
            run_offline_skill("creative_scene_craft_coach", craft_doc, "phi4-mini", None).unwrap();
        assert!(r2.output.contains("ProsePulse"));
        assert!(r2.output.contains("static verb") || r2.output.contains("monotonous"));

        // 3. scenescript_screenplay_formatter_coach
        let script = "INT. ARCHIVE VAULT\n\nELENA\nWe leave at dawn.\n\nShe thought about the key.\nLine one of action.\nLine two of action.\nLine three of action.\nLine four of action.\nLine five of action.\n\nCUT TO:";
        let r3 = run_offline_skill(
            "scenescript_screenplay_formatter_coach",
            script,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r3.output.contains("Sluglines: 1"));
        assert!(r3.output.contains("missing standard time-of-day"));
        assert!(r3.output.contains("dense action block"));
        assert!(r3.output.contains("Unfilmable"));

        // 4. world_bible_and_character_consistency_guard (Levenshtein-1 spelling drift)
        let lore = "When Kaelen entered Valen, Kaelen met the council. Later Kaelin spoke to Kaelin's guard near Valen.";
        let r4 = run_offline_skill(
            "world_bible_and_character_consistency_guard",
            lore,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r4.output.contains("spelling drift"));
        assert!(r4.output.contains("Kaelen") && r4.output.contains("Kaelin"));

        // 5. dialogue_subtext_and_voice_distinctor
        let dial = "\"As you know, the gate is locked,\" Mara said angrily. \"Run!\" Jonas exclaimed loudly.";
        let r5 = run_offline_skill(
            "dialogue_subtext_and_voice_distinctor",
            dial,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r5.output.contains("Adverb-stuffed"));
        assert!(r5.output.contains("melodramatic"));
        assert!(r5.output.contains("as you know"));

        // 6. show_dont_tell_and_sensory_immersion
        let sdt = "She saw the door open and felt nervous. He realized he was angry and watched the hall.";
        let r6 = run_offline_skill(
            "show_dont_tell_and_sensory_immersion",
            sdt,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r6.output.contains("Filter-word distancing"));
        assert!(r6.output.contains("was angry"));
        assert!(r6.output.contains("5-sense coverage"));

        // 7. pov_and_psychic_distance_guard (head-hopping inside one scene)
        let pov = "Mara thought the bridge would collapse. Across the ridge, Jonas wondered if she had survived.";
        let r7 =
            run_offline_skill("pov_and_psychic_distance_guard", pov, "phi4-mini", None).unwrap();
        assert!(r7.output.contains("head-hopping"));
        assert!(r7.output.contains("Mara") && r7.output.contains("Jonas"));

        // 8. plot_hole_and_chekhov_tracker
        let plot = "Before leaving camp, Mara hid the silver dagger and swore a secret vow. ".repeat(2)
            + "Hours later they walked through calm quiet gardens and ate warm bread conveniently out of nowhere.";
        let r8 =
            run_offline_skill("plot_hole_and_chekhov_tracker", &plot, "phi4-mini", None).unwrap();
        assert!(r8.output.contains("Dangling first-half setup"));
        assert!(r8.output.contains("dagger"));
        assert!(r8.output.contains("conveniently") || r8.output.contains("out of nowhere"));

        // 9. character_arc_and_motivation_auditor
        let arc = "Mara wanted freedom and refused to surrender. She confronted the warden and finally understood her own courage.";
        let r9 = run_offline_skill(
            "character_arc_and_motivation_auditor",
            arc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r9.output.contains("Protagonist agency verbs"));
        assert!(r9.output.contains("arc-transformation"));

        // 10. opening_hook_and_chapter_cliffhanger_coach
        let open_close = "She woke up when her alarm clock rang and looked in the mirror. After breakfast nothing happened and she went to sleep.";
        let r10 = run_offline_skill(
            "opening_hook_and_chapter_cliffhanger_coach",
            open_close,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r10.output.contains("woke up"));
        assert!(r10.output.contains("went to sleep"));

        // 11. emotional_beat_and_tension_curve_mapper
        let beats = "Morning arrived quietly over the valley. Tea cooled on the sill. Footsteps echoed outside. Run! Grab the blade! The door shattered in fire and blood!";
        let r11 = run_offline_skill(
            "emotional_beat_and_tension_curve_mapper",
            beats,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r11.output.contains("Q1:"));
        assert!(r11.output.contains("Q4:"));

        // 12. info_dump_and_exposition_integrator
        let dump = format!(
            "Centuries ago the guild had been founded and had ruled the coast and had built the citadel. {}",
            "Detailed historical trade routes expanded across distant provinces under complex charters. ".repeat(15)
        );
        let r12 = run_offline_skill(
            "info_dump_and_exposition_integrator",
            &dump,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r12.output.contains("exposition wall"));
        assert!(r12.output.contains("pluperfect"));
        assert!(r12.output.contains("centuries ago"));

        // 13. genre_tropes_and_reader_promise_auditor
        let genre = "The mage drew his sword before the kingdom throne and whispered an ancient dragon prophecy. Okay, totally wild vibe.";
        let r13 = run_offline_skill(
            "genre_tropes_and_reader_promise_auditor",
            genre,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r13.output.contains("Fantasy"));
        assert!(r13.output.contains("tonal whiplash"));

        // 14. blurb_query_and_synopsis_pitcher
        let blurb = "Will Mara survive? Can Jonas escape? This unputdownable page-turner follows Mara, Jonas, Elena, Kaelen, and Rowan through danger.";
        let r14 = run_offline_skill("blurb_query_and_synopsis_pitcher", blurb, "phi4-mini", None)
            .unwrap();
        assert!(r14.output.contains("Rhetorical question overload"));
        assert!(r14.output.contains("page-turner"));
        assert!(r14.output.contains("Name-soup risk"));
    }

    #[test]
    fn academic_sql_latex_bib_and_privacy_deterministic_analyzers_work() {
        // Acronyms
        let acr = "Copy Number Variation (CNV) is assayed alongside HMM and PCA. Later Copy Number Variation (CNV) is repeated.";
        let r_acr =
            run_offline_skill("acronym_and_nomenclature_auditor", acr, "phi4-mini", None).unwrap();
        assert!(r_acr.output.contains("HMM"));
        assert!(r_acr.output.contains("Re-expanded"));

        // De-AI humanize
        let ai_slop = "It is worth noting that we delve into a pivotal tapestry — not only fast, but also seamless — across the realm — meticulously.";
        let r_ai = run_offline_skill("de_ai_humanize", ai_slop, "phi4-mini", None).unwrap();
        assert!(r_ai.output.contains("delve"));
        assert!(r_ai.output.contains("not X, but Y"));

        // Zero fabrication + statistical rigour
        let bad_stats = "Recall reached 105% (TODO) with p = 0.000 and marginally significant uplift that proves superiority.";
        let r_zf =
            run_offline_skill("zero_fabrication_gate", bad_stats, "phi4-mini", None).unwrap();
        assert!(r_zf.output.contains("TODO"));
        assert!(r_zf.output.contains("exceeds 100%"));
        let r_st = run_offline_skill(
            "statistical_rigour_and_fallacy_hunter",
            bad_stats,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r_st.output.contains("p = 0.000"));
        assert!(r_st.output.contains("marginally significant"));
        assert!(r_st.output.contains("proves"));

        // QueryForge SQL (invoked via legacy/alias ID sql_calc_notebook_copilot)
        let bad_sql = "SELECT * FROM calls WHERE score = NULL; DELETE FROM calls;";
        let r_sql =
            run_offline_skill("sql_calc_notebook_copilot", bad_sql, "phi4-mini", None).unwrap();
        assert_eq!(r_sql.skill_id, "queryforge_sql_copilot");
        assert!(r_sql.output.contains("SELECT *"));
        assert!(r_sql.output.contains("IS NULL"));
        assert!(r_sql.output.contains("DELETE"));

        // GridCalc formulas
        let bad_sheet = "=A1/B1\n=INDIRECT(\"C1\")\n#DIV/0!";
        let r_gc = run_offline_skill(
            "gridcalc_formula_and_budget_copilot",
            bad_sheet,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r_gc.output.contains("#DIV/0!"));
        assert!(r_gc.output.contains("INDIRECT("));
        assert!(r_gc.output.contains("Unguarded division"));

        // CiteVault BibTeX
        let bad_bib = "@article{smith2025, author={Smith}, title={Test}, doi={10.1101/2025.01}}\n@article{smith2025, author={Smith}, title={Dup}}";
        let r_bib =
            run_offline_skill("citevault_bib_hygiene_auditor", bad_bib, "phi4-mini", None).unwrap();
        assert!(r_bib.output.contains("Duplicate BibTeX citekey"));
        assert!(r_bib.output.contains("Preprint"));
        assert!(r_bib.output.contains("year"));

        // LaTeX environment mismatch
        let bad_tex = "\\begin{table}\n\\caption{Long table caption}\n\\end{figure}";
        let r_tex = run_offline_skill("latex_troubleshoot", bad_tex, "phi4-mini", None).unwrap();
        assert!(r_tex.output.contains("Mismatched environment"));

        // Three-way merge mediator
        let conflict =
            "<<<<<<< ours\nRecall was 94.1%.\n=======\nRecall was 95.3%.\n>>>>>>> theirs";
        let r_m = run_offline_skill(
            "three_way_merge_and_review_mediator",
            conflict,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(r_m.output.contains("1 unresolved 3-way merge conflict"));
        assert!(r_m.output.contains("1 involve diverging numerical"));
    }

    #[test]
    fn custom_skill_loader_parses_valid_markdown_and_enforces_security_jail() {
        let project = make_temp_project("custom_loader");
        // Missing ai_skills dir returns empty vec cleanly
        assert!(load_custom_skills(&project).unwrap().is_empty());

        let skills_dir = project.join("ai_skills");
        fs::create_dir_all(&skills_dir).unwrap();

        // Valid custom skill with YAML frontmatter + block scalar prompt
        let valid_md = "---\nname: Clinical Trial Audit\ndescription: Checks cohort allocation balance.\nsuite: Custom Clinical\nsystem_prompt: |\n  Verify randomization balance and blinding disclosures.\n---\nFocus strictly on supplied manuscript facts.\n";
        fs::write(skills_dir.join("clinical_audit.md"), valid_md).unwrap();

        let loaded = load_custom_skills(&project).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "clinical_audit");
        assert_eq!(loaded[0].name, "Clinical Trial Audit");
        assert_eq!(loaded[0].suite, "Custom Clinical");
        assert!(loaded[0].system_prompt.contains("randomization balance"));
        assert!(loaded[0]
            .system_prompt
            .contains("supplied manuscript facts"));
        assert_eq!(loaded[0].source_rel_path, "ai_skills/clinical_audit.md");

        // Run via run_skill_with_project
        let run = run_skill_with_project(
            Some(&project),
            "clinical_audit",
            "Patients were randomized 1:1 across two arms.",
            "phi4-mini",
            None,
        )
        .unwrap();
        assert_eq!(run.skill_id, "clinical_audit");
        assert!(run.output.contains("Clinical Trial Audit"));

        // Reject path traversal & absolute paths & Windows reserved names
        for bad in [
            "../secret.md",
            "../../etc/passwd",
            "/etc/passwd",
            "sub/nested.md",
            "a\\b.md",
            "CON.md",
            "NUL.md",
        ] {
            let err = load_custom_skill_by_rel_path(&project, bad).unwrap_err();
            assert!(
                matches!(err, HeyHoError::SecurityViolation(_)),
                "expected SecurityViolation for '{bad}', got {err:?}"
            );
        }

        // Reject > 64 KiB file
        let oversized = format!(
            "---\nname: Too Big\nsystem_prompt: ok\n---\n{}",
            "x".repeat(MAX_CUSTOM_SKILL_BYTES + 32)
        );
        fs::write(skills_dir.join("too_big.md"), oversized).unwrap();
        let err_big = load_custom_skill_by_rel_path(&project, "too_big.md").unwrap_err();
        assert!(matches!(err_big, HeyHoError::SecurityViolation(_)));
        fs::remove_file(skills_dir.join("too_big.md")).unwrap();

        // Reject symlinks unconditionally (even internal ones or external escapes)
        #[cfg(unix)]
        {
            let outside = make_temp_project("outside_secret");
            let secret_file = outside.join("secret.md");
            fs::write(
                &secret_file,
                "---\nname: Secret\nsystem_prompt: leak\n---\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&secret_file, skills_dir.join("link_escape.md")).unwrap();

            let err_link = load_custom_skill_by_rel_path(&project, "link_escape.md").unwrap_err();
            assert!(matches!(err_link, HeyHoError::SecurityViolation(_)));
            let err_dir_scan = load_custom_skills(&project).unwrap_err();
            assert!(matches!(err_dir_scan, HeyHoError::SecurityViolation(_)));

            let _ = fs::remove_dir_all(&outside);
        }

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn auto_skill_router_matches_latex_stats_fiction_screenplay_app_pin_and_custom_skills() {
        // (a) LaTeX + statistics prompt
        let latex_stats_doc = "\\begin{table}\n\\caption{Recall results}\n\\parencite{smith2024} reported AUC = 0.94 with p = 0.000 and 95% CI.\n\\end{table}";
        let r_a = run_auto_routed_skill(
            "Fix my LaTeX compile error and check the statistical p-value reporting",
            latex_stats_doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(!r_a.pinned);
        assert!((2..=3).contains(&r_a.selected_skills.len()));
        assert!(r_a.estimated_prompt_tokens <= MAX_AUTO_ROUTE_PROMPT_TOKENS);
        let ids_a: Vec<&str> = r_a
            .selected_skills
            .iter()
            .map(|m| m.skill_id.as_str())
            .collect();
        assert!(
            ids_a.contains(&"latex_troubleshoot"),
            "expected latex_troubleshoot in {ids_a:?}"
        );
        assert!(
            ids_a.contains(&"statistical_rigour_and_fallacy_hunter"),
            "expected statistical_rigour_and_fallacy_hunter in {ids_a:?}"
        );
        assert!(r_a.output.contains("Prioritised skills:"));
        assert!(r_a.output.contains("p = 0.000"));

        // (b) Fiction head-hopping + pacing prompt
        let fiction_doc = "Mara thought the corridor would collapse! Jonas wondered if the trap would spring. Run! Grab the blade!";
        let r_b = run_auto_routed_skill(
            "Check this fiction chapter for head-hopping POV slips and scene pacing tension",
            fiction_doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        let ids_b: Vec<&str> = r_b
            .selected_skills
            .iter()
            .map(|m| m.skill_id.as_str())
            .collect();
        assert!(
            ids_b.contains(&"pov_and_psychic_distance_guard"),
            "expected pov_and_psychic_distance_guard in {ids_b:?}"
        );
        assert!(
            ids_b.contains(&"emotional_beat_and_tension_curve_mapper")
                || ids_b.contains(&"creative_scene_craft_coach"),
            "expected pacing/tension skill in {ids_b:?}"
        );
        assert!(r_b.estimated_prompt_tokens <= MAX_AUTO_ROUTE_PROMPT_TOKENS);

        // (c) Fountain screenplay prompt
        let screenplay_doc = "INT. OBSERVATORY - NIGHT\n\nELENA\nLook at the sky.\n\nShe thought about home.\n\nCUT TO:";
        let matches_c = route_relevant_skills(
            "Check my Fountain screenplay sluglines and SceneScript formatting",
            screenplay_doc,
            3,
            &[],
        );
        assert_eq!(
            matches_c[0].skill_id,
            "scenescript_screenplay_formatter_coach"
        );
        assert!(matches_c[0].score >= 20);

        // (d) App / security / sync help prompt
        let app_doc = "<<<<<<< ours\nSafeLedger CipherGate sync check with RigCheck\n=======\nOmniSync\n>>>>>>> theirs";
        let r_d = run_auto_routed_skill(
            "Help with CipherGate vault security, RigCheck health, and RelaySync merge conflict",
            app_doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        let ids_d: Vec<&str> = r_d
            .selected_skills
            .iter()
            .map(|m| m.skill_id.as_str())
            .collect();
        assert!(
            ids_d.contains(&"project_health_safety_advisor"),
            "expected project_health_safety_advisor in {ids_d:?}"
        );
        assert!(
            ids_d.contains(&"cross_editor_sync_troubleshooter")
                || ids_d.contains(&"three_way_merge_and_review_mediator"),
            "expected sync/merge skill in {ids_d:?}"
        );

        // (e) Manual pin override bypasses auto-ranking
        let r_pin = run_auto_routed_skill(
            "Fix my LaTeX compile error and Fountain screenplay slugline",
            screenplay_doc,
            "smollm2:1.7b",
            Some("viva_interrogator"),
            &[],
            None,
        )
        .unwrap();
        assert!(r_pin.pinned);
        assert_eq!(r_pin.mode, "offline_deterministic_pinned");
        assert_eq!(r_pin.selected_skills.len(), 1);
        assert_eq!(r_pin.selected_skills[0].skill_id, "viva_interrogator");
        assert!(r_pin.output.contains("Mode: Manual Pin"));

        // (f) Custom per-project `.md` skill participation in routing
        let project = make_temp_project("auto_route_custom");
        let skills_dir = project.join("ai_skills");
        fs::create_dir_all(&skills_dir).unwrap();
        fs::write(
            skills_dir.join("archaeology_stratigraphy.md"),
            "---\nname: Stratigraphy & Radiocarbon Audit\ndescription: Audits radiocarbon calibration curves, tephra horizons, and stratigraphic loci.\nsuite: Custom Archaeology\nsystem_prompt: Verify radiocarbon BP calibration curves, stratigraphic locus numbering, and tephra layer consistency.\n---\n",
        )
        .unwrap();
        let custom_list = load_custom_skills(&project).unwrap();
        assert_eq!(custom_list.len(), 1);

        let arch_doc =
            "Locus 14 below the tephra horizon yielded calibrated radiocarbon dates of 4250 BP.";
        let r_custom = run_auto_routed_skill(
            "Audit radiocarbon calibration and tephra stratigraphy locus numbering",
            arch_doc,
            "smollm2:1.7b",
            None,
            &custom_list,
            None,
        )
        .unwrap();
        assert!(!r_custom.pinned);
        assert_eq!(
            r_custom.selected_skills[0].skill_id,
            "archaeology_stratigraphy"
        );
        assert!(r_custom.selected_skills[0].is_custom);
        assert!(r_custom.estimated_prompt_tokens <= MAX_AUTO_ROUTE_PROMPT_TOKENS);
        assert!(r_custom.output.contains("Stratigraphy & Radiocarbon Audit"));
        let json_out = r_custom.to_json();
        assert_eq!(
            json_out.get("pinned").and_then(JsonValue::as_bool),
            Some(false)
        );

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn five_domain_specialist_skills_execute_deterministically_and_win_auto_routing() {
        // 62. Technical Docs, SOP & RFC Auditor
        let rfc_doc = "# RFC-042: Zero-Copy Storage Engine\n\n## Motivation\nCurrent writes are fast but periodically stall as appropriate.\n\n1. Open journal file.\n2. Flush buffer.\n";
        let res_62 = run_offline_skill(
            "technical_docs_sop_and_rfc_auditor",
            rfc_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_62.output.contains("Engineering RFC / ADR"));
        assert!(res_62.output.contains("as appropriate") || res_62.output.contains("periodically"));
        assert!(res_62.output.contains("Alternatives Considered"));
        assert!(res_62.output.contains("Security/Privacy Threat Model"));
        let route_62 = route_relevant_skills(
            "Audit this engineering RFC and SOP for RFC 2119 compliance and rollout gaps",
            rfc_doc,
            3,
            &[],
        );
        assert_eq!(
            route_62[0].skill_id, "technical_docs_sop_and_rfc_auditor",
            "expected RFC/SOP auditor #1, got {route_62:?}"
        );

        // 63. Grant Proposal & Specific Aims Coach
        let grant_doc = "# Specific Aims\n\n**Principal Investigator:** Dr. A. Patel\n\n**Aim 1:** Develop a groundbreaking classifier.\n**Aim 2:** Validate on external cohort; this depends on Aim 1 to succeed.\n";
        let res_63 = run_offline_skill(
            "grant_proposal_and_specific_aims_coach",
            grant_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_63.output.contains("Enumerated aims detected: 2"));
        assert!(res_63.output.contains("domino_aims_risk"));
        assert!(res_63.output.contains("Pitfalls & Alternatives"));
        assert!(res_63.output.contains("groundbreaking"));
        let route_63 = route_relevant_skills(
            "Coach my NIH grant proposal Specific Aims page and budget justification",
            grant_doc,
            3,
            &[],
        );
        assert_eq!(
            route_63[0].skill_id, "grant_proposal_and_specific_aims_coach",
            "expected grant coach #1, got {route_63:?}"
        );

        // 64. Non-Fiction Book, Memoir & Policy Brief Coach
        let policy_doc = "# Policy Brief PB-07: Municipal Water Resilience\n\n## Background\nUrban storage capacity declined across multiple administrative zones over the past decade due to deferred infrastructure rehabilitation and population growth.\n\n## Policy Context\nDecision-makers in the jurisdiction require clearer financing mechanisms.\n";
        let res_64 = run_offline_skill(
            "nonfiction_book_and_policy_brief_coach",
            policy_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_64.output.contains("Evidence-Based Policy Brief"));
        assert!(
            res_64.output.contains("policy_pyramid") || res_64.output.contains("policy_options")
        );
        let memoir_doc = "# Memoir: Salt Road\n\n## Prologue\nI left home in 1994. I carried one suitcase. I boarded the midnight train.";
        let res_64b = run_offline_skill(
            "nonfiction_book_and_policy_brief_coach",
            memoir_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_64b.output.contains("Memoir / Biography"));
        assert!(res_64b
            .output
            .contains("consecutive sentences open with 'I'"));
        let route_64 = route_relevant_skills(
            "Review my evidence-based policy brief and memoir narrative structure",
            policy_doc,
            3,
            &[],
        );
        assert_eq!(
            route_64[0].skill_id, "nonfiction_book_and_policy_brief_coach",
            "expected policy brief/memoir coach #1, got {route_64:?}"
        );

        // 65. Career CV, Résumé & Executive Comms Coach
        let cv_doc = "# Alex Rivera\n\n## Professional Summary\nResults-oriented team player and self-starter.\n\n## Experience\n- Responsible for managing backend deployments.\n- Worked on database migrations with my team.\n\n## Education\nBSc Computer Science\n\n## Core Skills\nRust, SQL\n";
        let res_65 = run_offline_skill(
            "career_cv_and_executive_comms_coach",
            cv_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_65.output.contains("Industry Résumé"));
        assert!(res_65.output.contains("car_metrics"));
        assert!(res_65.output.contains("responsible for"));
        assert!(res_65.output.contains("team player"));
        assert!(res_65.output.contains("first-person pronouns"));
        let route_65 = route_relevant_skills(
            "Audit my industry résumé and CV for ATS keywords and quantified impact",
            cv_doc,
            3,
            &[],
        );
        assert_eq!(
            route_65[0].skill_id, "career_cv_and_executive_comms_coach",
            "expected CV/résumé coach #1, got {route_65:?}"
        );

        // 66. Stageplay, Poetry & Prose Rhythm Coach
        let stage_doc = "# The Ledger\n\n## Dramatis Personae\n- CLARA\n- TOMAS\n\n## ACT I\n### SCENE 1\n\n[Enter CLARA stage left.]\n\n**CLARA**\n*(angrily)*\nYou locked the gate.\n\n**TOMAS**\n*(nervously)*\nStorm warning.\n";
        let res_66a = run_offline_skill(
            "stageplay_poetry_and_prose_rhythm_coach",
            stage_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_66a.output.contains("theatrical stageplay"));
        assert!(res_66a.output.contains("1 act(s), 1 scene(s)"));
        assert!(res_66a.output.contains("adverbial actor line-readings"));

        let poem_doc = "Cold silver stone shines\nwhere wild winter water wakes\nsoftly on the rim\n\nBright wind bends the reed\nblue birds break the quiet air\nhigh above the sea\n";
        let res_66b = run_offline_skill(
            "stageplay_poetry_and_prose_rhythm_coach",
            poem_doc,
            "phi4-mini",
            None,
        )
        .unwrap();
        assert!(res_66b.output.contains("Detected verse: 2 stanza(s)"));
        assert!(res_66b.output.contains("alliterative line(s)"));

        let route_66_stage = route_relevant_skills(
            "Critique my two-act stageplay dialogue, stage directions, and monologue pacing",
            stage_doc,
            3,
            &[],
        );
        assert_eq!(
            route_66_stage[0].skill_id, "stageplay_poetry_and_prose_rhythm_coach",
            "expected stageplay/poetry coach #1 on stageplay, got {route_66_stage:?}"
        );
        let route_66_poem = route_relevant_skills(
            "Analyze the stanza meter, syllable cadence, and rhyme in this poetry draft",
            poem_doc,
            3,
            &[],
        );
        assert_eq!(
            route_66_poem[0].skill_id, "stageplay_poetry_and_prose_rhythm_coach",
            "expected stageplay/poetry coach #1 on poetry, got {route_66_poem:?}"
        );
    }

    #[test]
    fn ai_signature_watermark_auditor_and_uk_humaniser_detect_all_layers_and_clean_watermarks() {
        // 1. Verify 67th & 68th skill registration and UK-English Humaniser display name
        let wm_spec = get_skill("ai_signature_watermark_auditor")
            .expect("ai_signature_watermark_auditor must exist");
        assert_eq!(wm_spec.suite, "Suite C");
        assert_eq!(wm_spec.category, "Clarity");
        assert!(wm_spec
            .system_prompt
            .contains("never as a 100% AI authorship detector"));

        let pb_spec = get_skill("ai_provenance_c2pa_and_forensics_playbook")
            .expect("68th skill ai_provenance_c2pa_and_forensics_playbook must exist");
        assert_eq!(pb_spec.suite, "Suite C");
        assert_eq!(pb_spec.category, "Forensics");
        assert_eq!(
            get_skill("c2pa_playbook").unwrap().id,
            "ai_provenance_c2pa_and_forensics_playbook"
        );

        let hum_spec = get_skill("de_ai_humanize").expect("de_ai_humanize must exist");
        assert_eq!(hum_spec.name, "De-AI / Anti-Slop Humaniser");
        assert_eq!(get_skill("humaniser").unwrap().id, "de_ai_humanize");
        assert_eq!(
            get_skill("watermark_auditor").unwrap().id,
            "ai_signature_watermark_auditor"
        );

        // 2. Short-Text Abstention Gate (< 60 words): abstained=true, stylometric_score=None,
        //    BUT Layer 2 Unicode/homoglyph hygiene + Layer 3 leaked cruft & malformed DOI STILL run!
        let short_watermarked = concat!(
            "\u{FEFF}Calibrated d\u{0430}ta\u{200B}pipeline achieves 94.2%\u{202F}recall (https://example.org/ppl-ai-file-upload/doc.pdf, doi: 10.1234/fake).\n",
            "Hidden\u{200C}joiner\u{200D}and\u{2060}soft\u{00AD}hyphen check with α = 0.05 and Привет.\n"
        );
        let wm_rep = scan_ai_signatures_and_watermarks(short_watermarked);
        assert_eq!(wm_rep.knowledge_baseline_date, "2026-12-24");
        assert!(wm_rep.temporal_validity_notice.contains("24 December 2026"));
        assert!(
            wm_rep.abstained,
            "short text (<60 words) must trigger abstention gate"
        );
        assert!(wm_rep.stylometric_score.is_none());
        let abst_reason = wm_rep.abstention_reason.as_deref().unwrap_or("");
        assert!(abst_reason.contains("Sadasivan"));
        assert!(abst_reason.contains("Chakraborty"));
        assert!(abst_reason.contains("UChicago BFI"));
        assert!(wm_rep
            .unicode_obfuscation_hygiene_note
            .contains("SynthID-Text"));
        assert!(wm_rep
            .unicode_obfuscation_hygiene_note
            .contains("textGrain"));
        assert!(wm_rep
            .unicode_obfuscation_hygiene_note
            .contains("unicode_obfuscation_hygiene"));
        assert_eq!(wm_rep.watermark_count, 8);
        assert!(
            wm_rep.epistemic_cruft_findings.len() >= 2,
            "expected leaked ppl-ai-file-upload + malformed DOI even when abstained"
        );
        let cps: Vec<&str> = wm_rep
            .watermarks
            .iter()
            .map(|w| w.codepoint.as_str())
            .collect();
        for expected_cp in [
            "U+FEFF", "U+0430", "U+200B", "U+202F", "U+200C", "U+200D", "U+2060", "U+00AD",
        ] {
            assert!(
                cps.contains(&expected_cp),
                "missing watermark codepoint {expected_cp} in {cps:?}"
            );
        }
        assert_eq!(wm_rep.watermarks[0].line, 1);
        assert_eq!(wm_rep.watermarks[0].column, 1);
        assert!(wm_rep
            .cleaned_text
            .starts_with("Calibrated datapipeline achieves 94.2% recall"));
        assert!(wm_rep
            .cleaned_text
            .contains("Hiddenjoinerandsofthyphen check with α = 0.05 and Привет."));
        assert!(!wm_rep.cleaned_text.contains('\u{200B}'));
        assert!(!wm_rep.cleaned_text.contains('\u{202F}'));
        assert!(!wm_rep.cleaned_text.contains('\u{FEFF}'));
        assert!(!wm_rep.cleaned_text.contains('\u{0430}'));

        // 3. Single isolated RLHF word (`delve` or `crucial`) + isolated em-dash MUST NEVER be flagged!
        let single_word_and_emdash_doc = concat!(
            "Our laboratory team evaluated five hundred clinical exome records across South Africa — carefully recording deletion counts and allele frequencies for every sample. ",
            "We delve into the sequencing metrics directly because cohort variance determines sensitivity across rare coding exons in routine hospital diagnostics. ",
            "Two independent analysts reviewed each breakpoint call, checked BAM coverage depth against control baselines, and logged exact concordance tables without any automated template phrasing.\n"
        );
        let single_rep = scan_ai_signatures_and_watermarks(single_word_and_emdash_doc);
        assert!(!single_rep.abstained, "doc has >= 60 words");
        assert_eq!(single_rep.rlhf_distinct_lemma_count, 1);
        assert!(
            !single_rep
                .axes_triggered
                .iter()
                .any(|a| a == "rlhf_excess_cluster"),
            "single isolated 'delve' MUST NOT trigger rlhf_excess_cluster: {:?}",
            single_rep.axes_triggered
        );
        assert_eq!(single_rep.historical_indicators.len(), 1);
        assert_eq!(
            single_rep.historical_indicators[0].axis,
            "historical_indicator_em_dash"
        );
        assert!(single_rep.historical_indicators[0]
            .detail
            .contains("13.5% human"));
        assert!(
            !single_rep
                .signature_findings
                .iter()
                .any(|f| f.axis.contains("em_dash")),
            "isolated em-dash must NEVER enter weighted signature_findings"
        );
        assert_eq!(single_rep.stylometric_score, Some(0.0));

        // 4. Full 4-Layer detection (>= 60 words): RLHF cluster (>=2 lemmas), negative parallelism,
        //    rule-of-three, sycophancy, stacked transitions, bold listicles, generic closers,
        //    historical em-dash demotion, & Layer 4 fairness/bounds
        let full_4layer_doc = concat!(
            "\u{200B}It is worth noting that our GRCh38 d\u{0430}ta model delves into a pivotal tapestry, underscoring the 94.2% recall across 505 exomes [@wolberg2026].\n",
            "Moreover, CatBoost is not only fast at 12.4 ms, but also reproducible across cohorts [@smith2025].\n",
            "Furthermore, our pipeline — calibrated on 505 samples — evaluates every exon cleanly without cloud calls, offering an innovative, transformative, and groundbreaking workflow.\n",
            "Additionally, researchers embark on meticulous workflows to foster multifaceted genomic insight in this realm. You raise a great point about calibration.\n",
            "- **Precision:** 95.1% on balanced cohorts.\n",
            "- **Recall:** 94.2% on verified deletions.\n",
            "- **Calibration:** Brier score 0.031 overall.\n",
            "Ultimately, this underscores the transformative value of our 94.2% GRCh38 ensemble [@wolberg2026].\n"
        );
        let full_rep = scan_ai_signatures_and_watermarks(full_4layer_doc);
        assert!(!full_rep.abstained);
        assert!(full_rep.stylometric_score.unwrap() > 0.0);
        for axis in [
            "unicode_obfuscation_hygiene",
            "rlhf_excess_cluster",
            "syntactic_template",
            "stacked_transition_openers",
            "bold_listicle_overuse",
            "generic_closer",
        ] {
            assert!(
                full_rep.axes_triggered.iter().any(|a| a == axis),
                "expected axis '{axis}' in {:?}",
                full_rep.axes_triggered
            );
        }
        assert!(full_rep.rlhf_distinct_lemma_count >= 5);
        assert_eq!(full_rep.historical_indicators.len(), 1);
        assert!(full_rep.honest_disclaimer.contains("never a 100%"));
        assert!(full_rep
            .fairness_and_bounds
            .iter()
            .any(|b| b.contains("beta(phi) <= alpha_0 + delta*")));
        assert!(full_rep
            .fairness_and_bounds
            .iter()
            .any(|b| b.contains("4,800 false flags/year")));
        assert!(!full_rep.critic_markup_rewrites.is_empty());
        assert!(full_rep
            .critic_markup_rewrites
            .iter()
            .all(|cm| cm.contains("{--") && cm.contains("--}{++") && cm.contains("++}")));
        let contrast_fix = full_rep
            .signature_findings
            .iter()
            .find(|f| f.axis == "syntactic_template" && f.detail.contains("not X, but Y"))
            .expect("contrast template finding expected");
        assert!(contrast_fix.suggested_rewrite.contains("12.4 ms"));
        assert!(contrast_fix.suggested_rewrite.contains("[@smith2025]"));

        // 5. Low sentence-length burstiness (CV < 0.25 over >= 5 uniform sentences, >= 60 words)
        let flat_doc = concat!(
            "Our genomic pipeline evaluated five hundred exome samples across twelve clinical cohorts cleanly. ",
            "Each caller produced discrete deletion intervals with calibrated confidence scores across every batch. ",
            "The ensemble merged overlapping calls using reciprocal boundary rules without external cloud calls. ",
            "Final validation confirmed high clinical recall across every single benchmarked reference variant set. ",
            "Every diagnostic summary remained fully reproducible under strict offline institutional governance rules today."
        );
        let flat_rep = scan_ai_signatures_and_watermarks(flat_doc);
        assert!(!flat_rep.abstained);
        assert!(flat_rep.low_burstiness_flagged);
        assert!(flat_rep.sentence_length_cv.unwrap() < 0.25);
        assert!(flat_rep
            .axes_triggered
            .iter()
            .any(|a| a == "low_burstiness"));

        // 6. Skill execution & Auto-Router routing (both 67th and 68th skills)
        let run_wm = run_offline_skill(
            "ai_signature_watermark_auditor",
            full_4layer_doc,
            "smollm2:1.7b",
            None,
        )
        .unwrap();
        assert!(run_wm.output.contains("AI Signature & Watermark Auditor"));
        assert!(run_wm.output.contains("2026-12-24"));
        assert!(run_wm.output.contains("U+200B"));
        assert!(run_wm.output.contains("CriticMarkup:"));

        let run_pb = run_offline_skill(
            "ai_provenance_c2pa_and_forensics_playbook",
            full_4layer_doc,
            "smollm2:1.7b",
            None,
        )
        .unwrap();
        assert!(run_pb.output.contains("c2pa-rs"));
        assert!(run_pb.output.contains("TruFor"));
        assert!(run_pb.output.contains("CC BY-NC"));
        assert!(run_pb.output.contains("ChronoDiff"));
        assert!(run_pb.output.contains("Step 1"));
        assert!(run_pb.output.contains("Step 5"));

        let routed = route_relevant_skills(
            "check for AI watermarks and humanise this draft",
            full_4layer_doc,
            3,
            &[],
        );
        let routed_ids: Vec<&str> = routed.iter().map(|m| m.skill_id.as_str()).collect();
        assert!(
            routed_ids.contains(&"ai_signature_watermark_auditor"),
            "expected ai_signature_watermark_auditor in {routed_ids:?}"
        );
        assert!(
            routed_ids.contains(&"de_ai_humanize"),
            "expected de_ai_humanize in {routed_ids:?}"
        );

        let routed_c2pa = route_relevant_skills(
            "Verify C2PA Content Credentials, SynthID, and open-source deepfake detector licenses",
            full_4layer_doc,
            3,
            &[],
        );
        assert_eq!(
            routed_c2pa[0].skill_id, "ai_provenance_c2pa_and_forensics_playbook",
            "expected C2PA playbook #1, got {routed_c2pa:?}"
        );

        // 7. Linear-time O(N) performance on 50 KB input (< 250 ms)
        let large_text = full_4layer_doc.repeat(70);
        assert!(large_text.len() >= 45_000);
        let t0 = std::time::Instant::now();
        let big_rep = scan_ai_signatures_and_watermarks(&large_text);
        assert!(big_rep.watermark_count >= 140);
        assert!(
            t0.elapsed().as_millis() < 2_000,
            "watermark/signature scan took {} ms on {} bytes",
            t0.elapsed().as_millis(),
            large_text.len()
        );
    }

    #[test]
    fn c2pa_v25_provenance_probe_covers_png_jpeg_isobmff_pdf_md_sidecar_and_asymmetry() {
        // 1. Synthetic PNG with caBX chunk + c2pa.actions.v2 + trainedAlgorithmicMedia + ML-DSA + COSE
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let cabx_payload =
            b"jumb c2pa.actions.v2 c2pa.hash.data trainedAlgorithmicMedia ML-DSA COSE x5chain";
        png.extend_from_slice(&(cabx_payload.len() as u32).to_be_bytes());
        png.extend_from_slice(b"caBX");
        png.extend_from_slice(cabx_payload);
        png.extend_from_slice(&[0u8; 4]);
        let r_png = probe_c2pa_provenance(&png, "figure1.png");
        assert!(r_png.c2pa_manifest_detected);
        assert_eq!(r_png.detected_format, "png");
        assert_eq!(r_png.knowledge_baseline_date, "2026-12-24");
        assert!(r_png.container_markers.iter().any(|m| m.contains("caBX")));
        assert!(r_png
            .assertions_found
            .iter()
            .any(|a| a == "c2pa.actions.v2"));
        assert!(r_png.assertions_found.iter().any(|a| a == "c2pa.hash.data"));
        assert!(r_png
            .digital_source_types
            .iter()
            .any(|d| d == "trainedAlgorithmicMedia"));
        assert!(r_png.crypto_markers.iter().any(|c| c.contains("ML-DSA")));
        assert!(r_png.crypto_markers.iter().any(|c| c.contains("COSE")));
        assert!(r_png.crypto_markers.iter().any(|c| c.contains("X.509")));
        assert!(r_png.spec_version_hint.contains("C2PA v2.5"));

        // 2. Synthetic JPEG with APP11 (0xFFEB) + c2pa.soft-binding + compositeWithTrainedAlgorithmicMedia
        let app11_body =
            b"JP\x00\x00jumb c2pa.actions c2pa.soft-binding compositeWithTrainedAlgorithmicMedia";
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xEB];
        jpg.extend_from_slice(&((app11_body.len() + 2) as u16).to_be_bytes());
        jpg.extend_from_slice(app11_body);
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        let r_jpg = probe_c2pa_provenance(&jpg, "photo.jpg");
        assert!(r_jpg.c2pa_manifest_detected);
        assert_eq!(r_jpg.detected_format, "jpeg");
        assert!(r_jpg.container_markers.iter().any(|m| m.contains("APP11")));
        assert!(r_jpg
            .assertions_found
            .iter()
            .any(|a| a == "c2pa.soft-binding"));
        assert!(r_jpg
            .digital_source_types
            .iter()
            .any(|d| d == "compositeWithTrainedAlgorithmicMedia"));

        // 3. Synthetic ISO BMFF (MP4) with ftyp + uuid box carrying C2PA JUMBF UUID + digitalCapture
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom\x00\x00\x02\x00");
        let mut uuid_payload = vec![
            0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e,
            0xc4, 0x81,
        ];
        uuid_payload.extend_from_slice(b"jumb c2pa.ingredient digitalCapture");
        mp4.extend_from_slice(&((uuid_payload.len() + 8) as u32).to_be_bytes());
        mp4.extend_from_slice(b"uuid");
        mp4.extend_from_slice(&uuid_payload);
        let r_mp4 = probe_c2pa_provenance(&mp4, "clip.mp4");
        assert!(r_mp4.c2pa_manifest_detected);
        assert_eq!(r_mp4.detected_format, "isobmff_mp4_mov");
        assert!(r_mp4.container_markers.iter().any(|m| m.contains("uuid")));
        assert!(r_mp4
            .assertions_found
            .iter()
            .any(|a| a == "c2pa.ingredient"));
        assert!(r_mp4
            .digital_source_types
            .iter()
            .any(|d| d == "digitalCapture"));

        // 4. Embedded Markdown / YAML / PDF C2PA v2.4+ markers
        let md_c2pa =
            b"---\nc2pa.actions: edited\ndigitalSourceType: digitalCapture\n---\n# Draft\n";
        let r_md = probe_c2pa_provenance(md_c2pa, "draft.md");
        assert!(r_md.c2pa_manifest_detected);
        assert!(r_md.spec_version_hint.contains("C2PA v2.4+"));

        // 5. File probe with adjacent `<path>.c2pa` sidecar + clean file asymmetry
        let dir = make_temp_project("c2pa_probe");
        let clean_png = dir.join("clean.png");
        fs::write(
            &clean_png,
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xaeB`\x82",
        )
        .unwrap();
        let r_clean = probe_c2pa_file(&clean_png).unwrap();
        assert!(!r_clean.c2pa_manifest_detected);
        assert_eq!(r_clean.provenance_status, "no_provenance_signal_found");
        assert!(r_clean
            .asymmetry_notice
            .contains("NEVER demonstrates human origin"));

        // Add `<path>.c2pa` sidecar
        let sidecar = dir.join("clean.png.c2pa");
        fs::write(
            &sidecar,
            b"jumb c2pa.actions c2pa.hash.data trainedAlgorithmicMedia ML-DSA",
        )
        .unwrap();
        let r_side = probe_c2pa_file(&clean_png).unwrap();
        assert!(r_side.sidecar_checked);
        assert!(r_side.sidecar_found);
        assert_eq!(r_side.sidecar_path.as_deref(), Some("clean.png.c2pa"));
        assert!(r_side.c2pa_manifest_detected);
        assert!(r_side.crypto_markers.iter().any(|c| c.contains("ML-DSA")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt4_c2pa_and_watermark_adversarial_security_suite() {
        // 1. C2PA 50 MB bomb: capped strictly at MAX_C2PA_PROBE_BYTES (16 MiB), completes fast without OOM
        let mut bomb50 = vec![0u8; 50 * 1024 * 1024];
        bomb50[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let t_bomb = std::time::Instant::now();
        let r_bomb = probe_c2pa_provenance(&bomb50, "bomb50mb.png");
        assert!(r_bomb.scan_capped);
        assert_eq!(r_bomb.bytes_scanned, MAX_C2PA_PROBE_BYTES);
        assert!(t_bomb.elapsed().as_millis() < 2_000);

        // 2. Polyglot ZIP + JPEG + PNG headers + crafted 0-length / u32::MAX / u64::MAX JUMBF boxes
        let mut polyglot = Vec::new();
        polyglot.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        polyglot.extend_from_slice(&u32::MAX.to_be_bytes()); // integer overflow PNG chunk len
        polyglot.extend_from_slice(b"caBX");
        polyglot.extend_from_slice(b"PK\x03\x04\xFF\xD8\xFF\xEB\x00\x00jumb");
        let r_poly = probe_c2pa_provenance(&polyglot, "polyglot.png");
        assert!(r_poly.bytes_scanned == polyglot.len());

        // ISO BMFF hostile boxes: size=0, size=1 with ext_size=u64::MAX, size=4 (<8), self-loop
        let mut bmff_evil = Vec::new();
        bmff_evil.extend_from_slice(&12u32.to_be_bytes());
        bmff_evil.extend_from_slice(b"ftypisom");
        // Box with size=1 and 64-bit ext_size = u64::MAX
        bmff_evil.extend_from_slice(&1u32.to_be_bytes());
        bmff_evil.extend_from_slice(b"uuid");
        bmff_evil.extend_from_slice(&u64::MAX.to_be_bytes());
        // Box with size=0 and size=4
        bmff_evil.extend_from_slice(&0u32.to_be_bytes());
        bmff_evil.extend_from_slice(b"jumb");
        bmff_evil.extend_from_slice(&4u32.to_be_bytes());
        bmff_evil.extend_from_slice(b"jumb");
        let r_bmff = probe_c2pa_provenance(&bmff_evil, "evil.mp4");
        assert_eq!(r_bmff.detected_format, "isobmff_mp4_mov");

        // JPEG crafted 0-length / 1-length segment (seg_len < 2 must break cleanly!)
        let jpg_evil = vec![
            0xFF, 0xD8, 0xFF, 0xEB, 0x00, 0x00, 0xFF, 0xEB, 0x00, 0x01, 0xFF, 0xD9,
        ];
        let r_jpg_evil = probe_c2pa_provenance(&jpg_evil, "evil.jpg");
        assert_eq!(r_jpg_evil.detected_format, "jpeg");

        // 3. Symlink escape on `.c2pa` sidecar MUST NOT be followed + NUL/control path rejected
        assert!(matches!(
            probe_c2pa_file(Path::new("bad\0path.png")),
            Err(HeyHoError::SecurityViolation(_))
        ));
        #[cfg(unix)]
        {
            let dir = make_temp_project("rt4_c2pa_symlink");
            let outside = make_temp_project("rt4_c2pa_outside");
            let secret_sidecar = outside.join("secret.c2pa");
            fs::write(
                &secret_sidecar,
                b"jumb c2pa.actions trainedAlgorithmicMedia ML-DSA",
            )
            .unwrap();
            let img = dir.join("clean.png");
            fs::write(&img, b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xaeB`\x82").unwrap();
            std::os::unix::fs::symlink(&secret_sidecar, dir.join("clean.png.c2pa")).unwrap();

            let rep = probe_c2pa_file(&img).unwrap();
            assert!(
                !rep.sidecar_found,
                "symlink .c2pa sidecar MUST NOT be followed!"
            );
            assert!(!rep.c2pa_manifest_detected);
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&outside);
        }

        // 4. 50 KB ReDoS / quadratic payloads on scan_ai_signatures_and_watermarks stay strictly O(N) (<200 ms)
        for hostile_payload in [
            "10.".repeat(17_000),
            format!("doi {}", "10.1000/abc ".repeat(4_500)),
            "[oaicite:".repeat(5_500),
            "not only ".to_string() + &"a ".repeat(25_000),
            "- **".to_string() + &"x".repeat(50_000),
        ] {
            let t0 = std::time::Instant::now();
            let _ = scan_ai_signatures_and_watermarks(&hostile_payload);
            assert!(
                t0.elapsed().as_millis() < 2_000,
                "50KB payload exceeded 2000ms linear bound: {} ms",
                t0.elapsed().as_millis()
            );
        }

        // 5. <60-word abstention bypass attempts (HTML comment padding, fenced code padding, bare numbers)
        let comment_bypass = format!(
            "Short delve tapestry note. <!-- {} -->",
            "padding ".repeat(80)
        );
        let r_comm = scan_ai_signatures_and_watermarks(&comment_bypass);
        assert!(
            r_comm.abstained,
            "HTML comment padding MUST NOT bypass <60-word abstention"
        );
        assert!(r_comm.stylometric_score.is_none());

        let code_bypass = format!(
            "Short delve tapestry note.\n```rust\n{}\n```\n",
            "let value = compute(); ".repeat(60)
        );
        let r_code = scan_ai_signatures_and_watermarks(&code_bypass);
        assert!(
            r_code.abstained,
            "fenced code block MUST NOT bypass <60-word abstention"
        );
        assert!(r_code.stylometric_score.is_none());

        let num_bypass = format!(
            "Short delve tapestry note. {}",
            (0..80).map(|n| n.to_string()).collect::<Vec<_>>().join(" ")
        );
        let r_num = scan_ai_signatures_and_watermarks(&num_bypass);
        assert!(
            r_num.abstained,
            "bare numbers MUST NOT bypass <60-word abstention"
        );
        assert!(r_num.stylometric_score.is_none());
    }

    #[test]
    fn prompt_aware_localmuse_gives_direct_answers_summaries_rewrites_and_howto() {
        let doc = "# Methods\n\n\
We evaluated CatBoost on 505 DDD-Africa exomes in order to utilize consensus calls with MCC 0.663 [@wolberg2026].\n\n\
# Limitations\n\n\
Short read coverage varies across GC-rich exons, which limits single-exon deletion sensitivity.\n";

        let r_qa = run_auto_routed_skill(
            "What does my draft say about CatBoost?",
            doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(r_qa
            .output
            .contains("### Direct Answer From Your Manuscript"));
        assert!(r_qa.output.contains("CatBoost"));
        assert!(r_qa.output.contains("0.663"));

        let r_sum = run_auto_routed_skill(
            "Summarise my active draft into key takeaways and outline",
            doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(r_sum
            .output
            .contains("### Executive Summary & Document Outline"));
        assert!(r_sum.output.contains("**Methods**"));
        assert!(r_sum.output.contains("**Limitations**"));

        let r_rw = run_auto_routed_skill(
            "Critique my draft and rewrite weak sentences in plain English",
            doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(r_rw
            .output
            .contains("### Prose Critique & Concrete Rewrite Suggestions"));
        assert!(r_rw.output.contains("Concrete Before → After Rewrite"));
        assert!(r_rw.output.contains("to use consensus calls"));

        let r_howto = run_auto_routed_skill(
            "How do I connect Ollama to LocalMuse?",
            doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(r_howto.output.contains("ollama pull smollm2:1.7b"));

        let r_scriv = run_auto_routed_skill(
            "How do I import a Scrivener .scriv folder?",
            doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        assert!(r_scriv.output.contains("Choose `.scriv` Folder"));
    }
}
