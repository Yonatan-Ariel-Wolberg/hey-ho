//! Pure-Rust **LocalMuse** 66-Skill Unified Offline AI Catalogue (Suites A–K, including
//! 14 Fiction, Screenplay & Narrative-Craft skills + 5 Domain-Specialist Document-Type skills),
//! Hierarchical Map-Reduce Whole-Manuscript Analyzer, and Jailed Per-Project
//! `<project>/ai_skills/*.md` Custom Skill Loader.
//!
//! Strictly rootless and air-gap safe:
//! - Zero external crates.io dependencies (`heyho-core` + Rust `std` + sibling modules only).
//! - Zero shell or subprocess execution; strictly text-in / text-out analysis.
//! - Zero network access beyond loopback `127.0.0.1:11434` via `OllamaClient`
//!   (16 GB RAM-safe open-weight tiers: `smollm2:1.7b`, `phi4-mini`, `mistral:7b-instruct`).
//! - Rich deterministic pure-Rust Zero-LLM offline analyzers for every suite and skill.
//! - Custom project skills strictly jailed to `<project_root>/ai_skills/*.md` via
//!   `heyho_core::fs_safe::safe_join`, refusing symlinks and files exceeding 64 KiB.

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

/// Complete 11-suite catalogue overview (Suites A–K, 66 built-in skills total).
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
        title: "Academic Prose, Clarity, Style & Humanization",
        skill_count: 6,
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

/// Descriptor for one of the 66 built-in LocalMuse offline AI skills.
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

/// Complete 66-Skill Unified LocalMuse Catalogue (Suites A–K), preserving all 15 legacy
/// `hey-ho` skill IDs verbatim, all 46 core domain/data/fiction craft skills, and 5
/// domain-specialist document-type coaches.
pub const OFFLINE_AI_SKILLS: [AiSkillSpec; 66] = [
    // =========================================================================
    // Suite A — App Mastery, Onboarding & Troubleshooting (6)
    // =========================================================================
    AiSkillSpec {
        id: "workspace_onboarding_coach",
        name: "Workspace Onboarding & Studio Router",
        suite: "Suite A",
        category: "Onboarding",
        system_prompt: "Guide the author through hey-ho studio modules (InkFlow, Folio Canvas, Typeset Studio, QuillBinder, SceneScript, GridCalc, LabBench, QueryForge, DataLoom, StatLens, VectorPlot, FlowSketch, TabulaPress, MetricBoard, CiteVault, PressForge, LocalMuse) matched to their draft.",
    },
    AiSkillSpec {
        id: "cross_editor_sync_troubleshooter",
        name: "Cross-Editor Sync & OmniSync Troubleshooter",
        suite: "Suite A",
        category: "Troubleshooting",
        system_prompt: "Diagnose round-trip sync conflicts across InkFlow, Folio Canvas, Typeset Studio, OmniSync, and ChronoDiff without losing citations, tables, or equations.",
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
        system_prompt: "Recommend the optimal FormCast layout, PressForge publication preset, SlideCraft deck style, PageLens typography profile, and StyleGuard dialect rules for the manuscript.",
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
        system_prompt: "Verify first-use acronym expansion, zero undefined or re-expanded acronyms, and strict preferred-term consistency with StyleGuard.",
    },
    AiSkillSpec {
        id: "executive_synthesis",
        name: "Whole-Manuscript Map-Reduce Synthesis",
        suite: "Suite B",
        category: "Synthesis",
        system_prompt: "Synthesize chapter summaries into a coherent thesis-wide or book-wide executive narrative, key findings digest, and gap report.",
    },
    // =========================================================================
    // Suite C — Academic Prose, Clarity, Style & Humanization (6)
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
        name: "De-AI / Anti-Slop Humanizer",
        suite: "Suite C",
        category: "Clarity",
        system_prompt: "Remove stock AI transitions, inflated claims, excessive em-dashes, and formulaic contrast constructions while preserving the author's natural voice.",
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
        system_prompt: "Audit spelling consistency (en-GB/ZA vs en-US), subject-verb agreement, punctuation hygiene, and concise academic syntax with StyleGuard.",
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
        system_prompt: "Flag direct and indirect patient re-identification cues, institutional filesystem paths, personal IDs, and secret tokens with CareKit and ShieldScan redaction.",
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
        system_prompt: "Analyze OmniSync and ChronoDiff 3-way merge conflict hunks and track-change review notes, highlighting numeric or citation divergences safely.",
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
        system_prompt: "Audit engineering RFCs, ADRs, API specifications, and ISO-aligned Standard Operating Procedures (SOPs) in InkFlow and FormCast for RFC 2119 normative clarity (MUST/SHOULD/MAY), document-control metadata, rollback and deviation handling, security threat models, and verifiable acceptance criteria.",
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
        system_prompt: "Coach trade and academic non-fiction books, memoirs, biographies, empirical case studies, and evidence-based policy briefs in InkFlow, QuillBinder, and FormCast for inverted-pyramid takeaways, comparative options matrices, archival grounding, and accessible executive clarity.",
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
        system_prompt: "Coach theatrical stageplays, poetry anthologies, and lyrical prose rhythm in SceneScript, InkFlow, and ProsePulse by auditing act/scene architecture, stage directions, speakability, stanza and syllable-meter cadence, sonic devices, and sentence burstiness.",
    },
];

/// Backwards-compatible and ergonomic aliases resolving to canonical IDs in [`OFFLINE_AI_SKILLS`].
const SKILL_ALIASES: &[(&str, &str)] = &[
    ("sql_calc_notebook_copilot", "queryforge_sql_copilot"),
    ("sql_copilot", "queryforge_sql_copilot"),
    ("calc_notebook_copilot", "gridcalc_formula_and_budget_copilot"),
    ("spreadsheet_copilot", "gridcalc_formula_and_budget_copilot"),
    ("notebook_copilot", "labbench_notebook_and_code_copilot"),
    ("etl_advisor", "dataloom_etl_recipe_advisor"),
    ("chart_designer", "vectorplot_and_flowsketch_designer"),
    ("bib_hygiene", "citevault_bib_hygiene_auditor"),
    ("screenplay_coach", "scenescript_screenplay_formatter_coach"),
    ("popia_review", "popia_phi_review"),
    ("humanize", "de_ai_humanize"),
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
    ("specific_aims_coach", "grant_proposal_and_specific_aims_coach"),
    ("policy_brief_coach", "nonfiction_book_and_policy_brief_coach"),
    ("memoir_coach", "nonfiction_book_and_policy_brief_coach"),
    ("nonfiction_coach", "nonfiction_book_and_policy_brief_coach"),
    ("cv_coach", "career_cv_and_executive_comms_coach"),
    ("resume_coach", "career_cv_and_executive_comms_coach"),
    ("career_comms_coach", "career_cv_and_executive_comms_coach"),
    ("stageplay_coach", "stageplay_poetry_and_prose_rhythm_coach"),
    ("poetry_coach", "stageplay_poetry_and_prose_rhythm_coach"),
    ("verse_rhythm_coach", "stageplay_poetry_and_prose_rhythm_coach"),
];

/// Looks up one of the 66 built-in skills by canonical ID or backwards-compatible alias.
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
    if let Some(&(_, canonical)) = SKILL_ALIASES.iter().find(|&&(alias, _)| alias == normalized) {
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
pub fn load_custom_skill_by_rel_path(
    project_root: &Path,
    rel_file: &str,
) -> Result<CustomAiSkill> {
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

    // Double-jail via safe_join against both project_root and ai_skills/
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
        HeyHoError::InvalidFormat(format!("custom skill '{rel_from_project}' is not valid UTF-8"))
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
            JsonValue::Array(self.selected_skills.iter().map(RoutedSkillMatch::to_json).collect()),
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
        prompt_terms: &["onboard", "getting started", "which module", "how do i use", "workspace", "inkflow", "quillbinder", "studio", "tutorial", "help me start"],
        doc_signals: &["hey-ho", "quillbinder", "inkflow"],
    },
    SkillRouteRule {
        id: "cross_editor_sync_troubleshooter",
        prompt_terms: &["sync", "omnisync", "cross-editor", "round-trip", "line ending", "crlf", "sync issue", "not syncing", "conflict", "chronodiff"],
        doc_signals: &["<<<<<<<", "=======", ">>>>>>>", "omnisync"],
    },
    SkillRouteRule {
        id: "import_migration_repair_advisor",
        prompt_terms: &["import", "migrate", "migration", "scrivener", "mojibake", "polymorph", "broken formatting", "rtf", "copy-paste", "overleaf import"],
        doc_signals: &["msonormal", "{\\rtf", "â€™", "Ã©"],
    },
    SkillRouteRule {
        id: "project_health_safety_advisor",
        prompt_terms: &["ciphergate", "safeledger", "shieldscan", "carekit", "vault", "backup", "project health", "security", "safety", "rootless", "proofseal"],
        doc_signals: &["ciphergate", "safeledger", "shieldscan", "carekit", "data:image/"],
    },
    SkillRouteRule {
        id: "template_and_style_selector",
        prompt_terms: &["template", "formcast", "preset", "slidecraft", "which style", "layout preset", "book template", "thesis template"],
        doc_signals: &["formcast", "slidecraft"],
    },
    SkillRouteRule {
        id: "offline_runtime_and_ram_tuner",
        prompt_terms: &["ram", "memory", "ollama", "16 gb", "16gb", "smollm", "phi4", "mistral", "slow model", "offline runtime", "localmuse", "loopback"],
        doc_signals: &["127.0.0.1:11434", "smollm2", "phi4-mini"],
    },
    // Suite B
    SkillRouteRule {
        id: "research_question_hypothesis_spine",
        prompt_terms: &["research question", "hypothesis", "hypotheses", "rq1", "objective", "argument spine", "aims"],
        doc_signals: &["rq1", "rq2", "h1", "hypothesis", "research question"],
    },
    SkillRouteRule {
        id: "chapter_outline_architect",
        prompt_terms: &["outline", "structure", "chapter plan", "fractalplan", "arcboard", "subsection", "headings", "table of contents"],
        doc_signals: &["fractalplan", "## ", "\\chapter{"],
    },
    SkillRouteRule {
        id: "cross_chapter_continuity_auditor",
        prompt_terms: &["cross-chapter", "continuity", "denominator", "cross-reference", "chapter mismatch", "sample size drift"],
        doc_signals: &["\\ref{", "chapter 1", "chapter 2", "n ="],
    },
    SkillRouteRule {
        id: "section_altitude_and_redundancy_guard",
        prompt_terms: &["redundancy", "redundant", "duplicate", "repetition", "repeating", "altitude", "results in methods"],
        doc_signals: &["## methods", "## results", "## discussion"],
    },
    SkillRouteRule {
        id: "acronym_and_nomenclature_auditor",
        prompt_terms: &["acronym", "abbreviation", "nomenclature", "terminology", "first use", "undefined acronym", "glossary"],
        doc_signals: &["abbreviations", "nomenclature", "(cnv)", "(wes)", "(es)"],
    },
    SkillRouteRule {
        id: "executive_synthesis",
        prompt_terms: &["executive summary", "synthesize", "synthesise", "whole manuscript", "map-reduce", "big picture", "digest"],
        doc_signals: &["# chapter", "\\chapter{"],
    },
    // Suite C
    SkillRouteRule {
        id: "plain_english",
        prompt_terms: &["plain english", "simplify", "clarity", "clearer", "jargon", "nominalisation", "hard to read"],
        doc_signals: &["utilisation", "implementation", "characterisation"],
    },
    SkillRouteRule {
        id: "de_ai_humanize",
        prompt_terms: &["humanize", "humanise", "ai slop", "sounds like ai", "de-ai", "cliche", "em-dash", "natural voice"],
        doc_signals: &["delve", "tapestry", "it is worth noting", "pivotal", "—"],
    },
    SkillRouteRule {
        id: "conciseness_and_bloat_trimmer",
        prompt_terms: &["concise", "trim", "bloat", "wordy", "wordiness", "cut words", "shorten", "tighten"],
        doc_signals: &["in order to", "due to the fact that", "it should be noted that"],
    },
    SkillRouteRule {
        id: "grammar_gb_us",
        prompt_terms: &["grammar", "spelling", "british", "american", "en-gb", "en-us", "south african", "styleguard", "punctuation"],
        doc_signals: &["styleguard", "analyze", "analyse", "color", "colour"],
    },
    SkillRouteRule {
        id: "readability_and_cognitive_load_coach",
        prompt_terms: &["readability", "flesch", "gunning fog", "cognitive load", "grade level", "sentence wall"],
        doc_signals: &["flesch", "readability"],
    },
    SkillRouteRule {
        id: "tone_and_audience_calibrator",
        prompt_terms: &["tone", "register", "audience", "hedging", "too informal", "too formal", "voice calibration"],
        doc_signals: &["undeniably", "revolutionary", "don't", "can't"],
    },
    // Suite D
    SkillRouteRule {
        id: "zero_fabrication_gate",
        prompt_terms: &["fabrication", "verify numbers", "hallucination", "placeholder", "fact check", "numeric guard", "todo", "tbd"],
        doc_signals: &["todo", "tbd", "placeholder", "xxx", "???"],
    },
    SkillRouteRule {
        id: "results_table_narrator",
        prompt_terms: &["narrate table", "describe table", "results table", "tabulapress", "metricboard", "summarize results"],
        doc_signals: &["tabulapress", "metricboard", "| ---", "\\midrule"],
    },
    SkillRouteRule {
        id: "statistical_rigour_and_fallacy_hunter",
        prompt_terms: &["statistics", "statistical", "p-value", "p value", "confidence interval", "effect size", "fallacy", "statlens", "auc", "regression", "power", "bonferroni", "fdr"],
        doc_signals: &["p =", "p <", "p=", "p<", "95% ci", "auc", "f1", "odds ratio", "marginally significant", "statlens"],
    },
    SkillRouteRule {
        id: "equation_notation_and_symbol_auditor",
        prompt_terms: &["equation", "math", "formula notation", "symbol collision", "variable", "denominator", "greek"],
        doc_signals: &["\\begin{equation", "\\begin{align", "\\frac{", "\\left", "$$"],
    },
    SkillRouteRule {
        id: "methods_reproducibility_auditor",
        prompt_terms: &["reproducibility", "methods", "container", "docker", "singularity", "nextflow", "version pin", "seed"],
        doc_signals: &["\\section{methods", "## methods", "nextflow", "singularity", "docker"],
    },
    SkillRouteRule {
        id: "table_caption_split",
        prompt_terms: &["caption", "lof", "lot", "list of figures", "list of tables", "short heading", "legend"],
        doc_signals: &["\\caption{", "figure 1:", "table 1:"],
    },
    // Suite E
    SkillRouteRule {
        id: "queryforge_sql_copilot",
        prompt_terms: &["sql", "queryforge", "sqlite", "select", "join", "where clause", "database query", "group by"],
        doc_signals: &["select ", " from ", " where ", " join ", "group by", "queryforge"],
    },
    SkillRouteRule {
        id: "gridcalc_formula_and_budget_copilot",
        prompt_terms: &["spreadsheet", "gridcalc", "excel", "budget", "formula", "iferror", "sum", "cell"],
        doc_signals: &["=sum(", "=if(", "#div/0!", "#ref!", "indirect(", "gridcalc"],
    },
    SkillRouteRule {
        id: "labbench_notebook_and_code_copilot",
        prompt_terms: &["notebook", "labbench", "python", "script", "code cell", "ipynb", "refactor code", "rng seed"],
        doc_signals: &["```python", "```r", "np.random", "labbench", "def "],
    },
    SkillRouteRule {
        id: "dataloom_etl_recipe_advisor",
        prompt_terms: &["etl", "dataloom", "csv", "tsv", "clean data", "missing values", "schema", "ragged rows"],
        doc_signals: &["dataloom", ",na,", "\tna\t", ",null,"],
    },
    SkillRouteRule {
        id: "vectorplot_and_flowsketch_designer",
        prompt_terms: &["chart", "plot", "diagram", "mermaid", "svg", "vectorplot", "flowsketch", "smartart", "palette", "colourblind", "colorblind"],
        doc_signals: &["```mermaid", "flowchart", "sequencediagram", "<svg", "vectorplot", "flowsketch"],
    },
    // Suite F
    SkillRouteRule {
        id: "citevault_bib_hygiene_auditor",
        prompt_terms: &["bibtex", "citevault", "bibliography", "ris", "doi", "preprint", "citekey", "references.bib"],
        doc_signals: &["@article{", "@inproceedings{", "@book{", "10.1101/", "citevault"],
    },
    SkillRouteRule {
        id: "citation_entailment",
        prompt_terms: &["citation", "cite", "entailment", "uncited", "grounded claim", "verify reference", "parencite"],
        doc_signals: &["\\parencite", "\\textcite", "\\cite{", "[@", "et al."],
    },
    SkillRouteRule {
        id: "literature_gap_and_synthesis_mapper",
        prompt_terms: &["literature review", "literature gap", "prior work", "recency", "synthesis map", "state of the art"],
        doc_signals: &["remains unclear", "few studies", "previous studies"],
    },
    SkillRouteRule {
        id: "nexusgraph_knowledge_linker",
        prompt_terms: &["nexusgraph", "wikilink", "backlink", "knowledge graph", "zettelkasten", "orphan note", "atlas explorer", "tags"],
        doc_signals: &["[[", "]]", "nexusgraph", "atlas explorer"],
    },
    SkillRouteRule {
        id: "memodeck_study_card_generator",
        prompt_terms: &["flashcard", "study card", "memodeck", "spaced repetition", "active recall", "cloze", "quiz me"],
        doc_signals: &["memodeck", "is defined as", "refers to"],
    },
    // Suite G
    SkillRouteRule {
        id: "latex_troubleshoot",
        prompt_terms: &["latex", "overleaf", "pdflatex", "xelatex", "lualatex", "typeset studio", "undefined control", "brace", "compile error", "overfull", "hbox", "macro"],
        doc_signals: &["\\begin{", "\\end{", "\\documentclass", "\\parencite", "overfull \\hbox", "undefined control sequence"],
    },
    SkillRouteRule {
        id: "docx_layout_audit",
        prompt_terms: &["docx", "word", "ooxml", "folio canvas", "pagelens", "orphan heading", "page break", "table overflow"],
        doc_signals: &["<w:tbl", "<w:p", "folio canvas", "pagelens"],
    },
    SkillRouteRule {
        id: "booktabs_and_table_clarity_refiner",
        prompt_terms: &["booktabs", "toprule", "midrule", "hline", "vertical rule", "resizebox", "latex table"],
        doc_signals: &["\\hline", "\\begin{tabular}", "\\resizebox", "|c|", "|l|"],
    },
    SkillRouteRule {
        id: "pressforge_epub_and_print_preflight",
        prompt_terms: &["epub", "pressforge", "print preflight", "isbn", "spine", "bleed", "alt text", "kdp", "ingram"],
        doc_signals: &["pressforge", "![](http", "![]("],
    },
    // Suite H
    SkillRouteRule {
        id: "reviewer2_critique",
        prompt_terms: &["reviewer 2", "reviewer #2", "hostile review", "peer review", "critique", "weaknesses", "desk reject"],
        doc_signals: &["limitations", "outperforms", "first to"],
    },
    SkillRouteRule {
        id: "viva_interrogator",
        prompt_terms: &["viva", "oral defence", "oral defense", "examiner", "thesis defense", "defence questions"],
        doc_signals: &["thesis", "dissertation", "doctoral"],
    },
    SkillRouteRule {
        id: "reviewer_rebuttal_drafter",
        prompt_terms: &["rebuttal", "response to reviewers", "trackboard", "point-by-point", "reviewer comment", "revision matrix"],
        doc_signals: &["reviewer 1", "comment 1", "r1.1", "trackboard"],
    },
    SkillRouteRule {
        id: "journal_submission_and_reporting_gate",
        prompt_terms: &["journal submission", "reporting guideline", "stard", "tripod", "consort", "prisma", "strobe", "dome", "competing interests"],
        doc_signals: &["data availability", "competing interests", "stard", "tripod"],
    },
    SkillRouteRule {
        id: "abstract_distiller",
        prompt_terms: &["abstract", "structured abstract", "word limit abstract", "background methods results"],
        doc_signals: &["abstract", "background:", "methods:", "results:"],
    },
    SkillRouteRule {
        id: "cover_letter_builder",
        prompt_terms: &["cover letter", "editor-in-chief", "highlights", "submission letter"],
        doc_signals: &["dear editor", "not under consideration"],
    },
    // Suite I
    SkillRouteRule {
        id: "popia_phi_review",
        prompt_terms: &["popia", "phi", "pii", "privacy", "de-identification", "redact", "patient id", "hipaa", "gdpr", "shieldscan"],
        doc_signals: &["/home/", "/users/", "popia", "patient"],
    },
    SkillRouteRule {
        id: "ethics_consent_and_ai_governance_auditor",
        prompt_terms: &["ethics", "hrec", "irb", "informed consent", "ai policy", "ai governance", "data sovereignty"],
        doc_signals: &["hrec", "irb", "informed consent", "ethics"],
    },
    SkillRouteRule {
        id: "three_way_merge_and_review_mediator",
        prompt_terms: &["merge", "three-way", "3-way", "criticmarkup", "tracked change", "chronodiff", "review comment", "resolve conflict"],
        doc_signals: &["<<<<<<<", "=======", ">>>>>>>", "{++", "{--", "{~~", "{>>"],
    },
    // Suite J — All 14 Fiction, Screenplay & Narrative Craft Skills
    SkillRouteRule {
        id: "fiction_continuity",
        prompt_terms: &["fiction continuity", "timeline", "eye color", "eye colour", "character continuity", "scene break", "castbook"],
        doc_signals: &["---", "midnight", "dawn", "blue eyes", "castbook"],
    },
    SkillRouteRule {
        id: "creative_scene_craft_coach",
        prompt_terms: &["scene craft", "prose rhythm", "burstiness", "static verb", "scene momentum", "prosepulse", "pacing"],
        doc_signals: &["prosepulse", " was ", " were "],
    },
    SkillRouteRule {
        id: "scenescript_screenplay_formatter_coach",
        prompt_terms: &["screenplay", "fountain", "slugline", "scenescript", "script format", "act break", "unfilmable", "camera beat", "dialogue cue"],
        doc_signals: &["int.", "ext.", "int./ext.", "cut to:", "fade in:", "fade out", "scenescript"],
    },
    SkillRouteRule {
        id: "world_bible_and_character_consistency_guard",
        prompt_terms: &["world bible", "worldbuilding", "world-building", "lore", "spelling drift", "character name", "faction", "castbook"],
        doc_signals: &["kingdom", "guild", "council", "citadel", "castbook"],
    },
    SkillRouteRule {
        id: "dialogue_subtext_and_voice_distinctor",
        prompt_terms: &["dialogue", "subtext", "speaker tag", "character voice", "adverb tag", "as you know", "conversations"],
        doc_signals: &["\"", "“", "said ", "whispered ", "exclaimed ", "as you know"],
    },
    SkillRouteRule {
        id: "show_dont_tell_and_sensory_immersion",
        prompt_terms: &["show don't tell", "show dont tell", "filter word", "sensory", "five senses", "immersion", "telling emotion"],
        doc_signals: &["saw ", "heard ", "felt ", "realized ", "noticed ", "was angry", "was nervous"],
    },
    SkillRouteRule {
        id: "pov_and_psychic_distance_guard",
        prompt_terms: &["head-hopping", "head hopping", "pov", "point of view", "psychic distance", "first person", "third person", "tense slip", "perspective"],
        doc_signals: &["thought ", "wondered ", "realized ", "knew ", "feared ", "wished "],
    },
    SkillRouteRule {
        id: "plot_hole_and_chekhov_tracker",
        prompt_terms: &["plot hole", "chekhov", "foreshadow", "setup", "payoff", "deus ex machina", "dangling thread"],
        doc_signals: &["dagger", "key", "prophecy", "promised", "conveniently", "out of nowhere"],
    },
    SkillRouteRule {
        id: "character_arc_and_motivation_auditor",
        prompt_terms: &["character arc", "protagonist", "motivation", "agency", "want vs need", "transformation", "stakes"],
        doc_signals: &["wanted", "refused", "confronted", "finally understood"],
    },
    SkillRouteRule {
        id: "opening_hook_and_chapter_cliffhanger_coach",
        prompt_terms: &["opening hook", "first page", "chapter ending", "cliffhanger", "hook", "woke up"],
        doc_signals: &["woke up", "alarm clock", "looked in the mirror", "went to sleep"],
    },
    SkillRouteRule {
        id: "emotional_beat_and_tension_curve_mapper",
        prompt_terms: &["pacing", "tension", "tension curve", "emotional beat", "sagging middle", "climax", "beats", "prosepulse"],
        doc_signals: &["!", "?", "blood", "scream", "escape", "run!"],
    },
    SkillRouteRule {
        id: "info_dump_and_exposition_integrator",
        prompt_terms: &["info dump", "info-dump", "exposition", "backstory", "lore dump", "pluperfect"],
        doc_signals: &["centuries ago", "had been", "had ruled", "according to legend"],
    },
    SkillRouteRule {
        id: "genre_tropes_and_reader_promise_auditor",
        prompt_terms: &["genre", "trope", "tropes", "reader promise", "fantasy", "sci-fi", "thriller", "romance", "anachronism"],
        doc_signals: &["dragon", "starship", "detective", "prophecy", "mage"],
    },
    SkillRouteRule {
        id: "blurb_query_and_synopsis_pitcher",
        prompt_terms: &["blurb", "query letter", "synopsis", "pitch", "back cover", "agent query", "logline"],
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

    let mut ranked: Vec<RoutedSkillMatch> = Vec::with_capacity(OFFLINE_AI_SKILLS.len() + custom_skills.len());

    // Pre-compute fast structural document cues once (O(n) single pass)
    let has_latex_doc = doc_text.contains("\\begin{")
        || doc_text.contains("\\documentclass")
        || doc_text.contains("\\parencite")
        || doc_text.contains("\\section{");
    let has_fountain_doc = doc_text.lines().any(|l| {
        let u = l.trim().to_ascii_uppercase();
        u.starts_with("INT.") || u.starts_with("EXT.") || u.starts_with("INT./EXT.") || u.starts_with("I/E.")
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
    let has_dialogue_quotes = doc_text.matches('"').count() >= 2 || doc_text.matches('“').count() >= 1;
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

    // 1. Score all 66 built-in LocalMuse skills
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
        if !prompt_lower.is_empty() && cs_name_lower.len() >= 4 && prompt_lower.contains(&cs_name_lower) {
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
    let (pinned, selected) = if let Some(pin_raw) = pinned_skill_id.map(str::trim).filter(|s| !s.is_empty()) {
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
        (false, route_relevant_skills(prompt, doc_text, 3, custom_skills))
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

    let route_header = format_routing_header(
        pinned,
        &selected,
        estimated_prompt_tokens,
    );
    let precheck_block = precheck_sections.join("\n\n");

    if let Some(ol) = client {
        if ol.is_available() {
            let mut augmented_chunks = Vec::with_capacity(chunks.len());
            for ch in &chunks {
                augmented_chunks.push(format!(
                    "User Request: {prompt}\n\nDeterministic Pre-Checks:\n{}\n\nManuscript Excerpt:\n{ch}",
                    truncate_str(&precheck_block, 1_200)
                ));
            }
            let llm_out = run_ollama_map_reduce(ol, model, &combined_system_prompt, &augmented_chunks)?;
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
                output: format!("{route_header}\n\n{precheck_block}\n\n[LocalMuse Local Model Response]\n{llm_out}"),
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
        output: format!("{route_header}\n\n{precheck_block}"),
    })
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
        "this", "that", "with", "from", "into", "your", "their", "about", "strictly", "provided",
        "text", "draft", "skill", "custom", "check", "audit", "verify", "review", "manuscript",
        "focus", "supplied", "facts", "using", "across", "within", "should", "must", "only",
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
        "nonfiction_book_and_policy_brief_coach" => analyze_nonfiction_and_policy_brief(text, &report),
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
    if text.contains("\\documentclass") || text.contains("\\section{") || text.contains("\\begin{") {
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
    if text.lines().any(|l| l.trim().starts_with('|') && l.trim().ends_with('|')) {
        modules.push("TabulaPress & DataLoom");
    }
    if modules.is_empty() {
        modules.push("InkFlow + QuillBinder + Folio Canvas");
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
            "- [omnisync] Mixed line endings detected ({crlf} CRLF vs {} LF-only lines); normalize before OmniSync.",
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
        out.push("- [omnisync] Clean line endings, balanced fences, and zero sync conflict markers across InkFlow/Folio Canvas/Typeset Studio.".into());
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
        out.push("- [formcast] Detected doctoral/monograph thesis -> select Typeset Studio Divided-Block Thesis + Folio Canvas OOXML parity + StyleGuard en-GB.".into());
    } else if has_imrad >= 3 {
        out.push("- [formcast] Detected IMRaD research manuscript -> select PressForge Journal preset + TabulaPress booktabs + CiteVault CSL.".into());
    } else if quote_count >= 6 {
        out.push("- [formcast] Detected narrative fiction manuscript -> select QuillBinder Novel + ProsePulse + PressForge EPUB/Print 6x9 preset.".into());
    } else {
        out.push("- [formcast] General technical/editorial document -> select InkFlow + FormCast Clean Report + PageLens preflight.".into());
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
    let has_hyp_prose = lower.contains("hypothesis") || lower.contains("hypotheses") || !hyps.is_empty();
    let has_verdict = ["supported", "refuted", "rejected", "confirmed", "in conclusion", "we demonstrate"]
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
        out.push("- [continuity] Unresolved cross-reference marker ('??' or empty \\ref{}) found.".into());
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
            undefined.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !reexpanded.is_empty() {
        out.push(format!(
            "- [acronym] Re-expanded acronym(s) defined multiple times: {}",
            reexpanded.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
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
            numbers.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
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

fn analyze_de_ai_humanize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    const AI_TELLS: &[&str] = &[
        "delve",
        "delves",
        "delving",
        "tapestry",
        "testament",
        "pivotal",
        "paramount",
        "underscores",
        "underscore",
        "multifaceted",
        "intricate",
        "realm",
        "beacon",
        "seamless",
        "seamlessly",
        "meticulous",
        "meticulously",
        "it is worth noting",
        "it is important to note",
        "not only",
        "in today's rapidly",
        "game-changer",
        "groundbreaking",
        "holistic approach",
    ];
    let mut hits = Vec::new();
    for &tell in AI_TELLS {
        if contains_word_phrase(&lower, tell) {
            hits.push(tell);
        }
    }
    if !hits.is_empty() {
        out.push(format!(
            "- [de_ai] Detected {} AI-slop cliché(s): {}",
            hits.len(),
            hits.into_iter().take(10).collect::<Vec<_>>().join(", ")
        ));
    }
    if lower.contains("not ") && lower.contains(", but ") {
        out.push(
            "- [de_ai] Detected 'not X, but Y' contrast framing; vary sentence structure to avoid formulaic rhythm."
                .into(),
        );
    }
    let em_dashes = text.matches('—').count() + text.matches(" -- ").count();
    let word_count = extract_lower_words(text).len().max(1);
    if em_dashes >= 3 && (em_dashes * 100 / word_count) >= 2 {
        out.push(format!(
            "- [de_ai] Heavy em-dash density ({em_dashes} em-dashes in {word_count} words); replace some with periods or commas."
        ));
    }
    if out.is_empty() {
        out.push("- [de_ai] Clean natural cadence: zero stock AI clichés or formulaic contrast tells detected.".into());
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
        "- [locale] Dialect audit -> US forms flagged under en-GB: {} | GB forms flagged under en-US: {}.",
        gb_rep.spelling_issue_count, us_rep.spelling_issue_count
    )];
    if gb_rep.spelling_issue_count > 0 && us_rep.spelling_issue_count > 0 {
        out.push(
            "- [locale] MIXED en-GB and en-US spellings detected in the same manuscript; lock one dialect in StyleGuard."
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
        out.push("- [punctuation] Stray space before punctuation (' ,' / ' .' / ' ;') detected.".into());
    }
    out
}

fn analyze_readability_cognitive_load(text: &str, report: &crate::linter::LintReport) -> Vec<String> {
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
                "may" | "might" | "could" | "possibly" | "appears" | "suggests" | "likely" | "potentially"
            )
        })
        .count();
    let boosters = words
        .iter()
        .filter(|w| {
            matches!(
                w.as_str(),
                "proves" | "undeniably" | "always" | "never" | "revolutionary" | "unprecedented" | "perfect" | "groundbreaking"
            )
        })
        .count();
    let first_person = words
        .iter()
        .filter(|w| matches!(w.as_str(), "i" | "we" | "our" | "us" | "my"))
        .count();
    let contractions = ["don't", "can't", "won't", "it's", "isn't", "aren't", "we're"]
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
    let has_effect_or_ci = ["95% ci", "ci:", "ci ", "odds ratio", "hazard ratio", "cohen", "auc", "f1", "r =", "r=", "effect size"]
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
    if text.contains('%') && !lower.contains("n =") && !lower.contains("n=") && !lower.contains("out of") && !lower.contains('/') {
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
    let has_env = ["docker", "singularity", "apptainer", "conda", "nextflow", "container", "sha-256", "seed"]
        .iter()
        .any(|k| lower.contains(k));
    if !has_version {
        out.push("- [reproducibility] No explicit software/tool version numbers detected in Methods.".into());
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
    for mutating in ["DROP ", "DELETE ", "TRUNCATE ", "ALTER ", "UPDATE ", "INSERT "] {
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
        out.push("- [queryforge_sql] Unbounded DELETE/UPDATE without a WHERE clause detected.".into());
    }
    if upper.contains("= NULL") || upper.contains("!= NULL") || upper.contains("<> NULL") {
        out.push("- [queryforge_sql] SQL NULL comparison bug ('= NULL' / '!= NULL'); use 'IS NULL' or 'IS NOT NULL'.".into());
    }
    if upper.contains(" JOIN ") && !upper.contains(" ON ") && !upper.contains(" USING") && !upper.contains("NATURAL JOIN") && !upper.contains("CROSS JOIN") {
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
            if t.contains('/') && !t.to_ascii_uppercase().contains("IFERROR") && !t.to_ascii_uppercase().contains("IF(") {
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
        out.push("- [vectorplot] SVG root missing 'viewBox' attribute — breaks zoom-in vector scaling.".into());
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
                if !key.is_empty() && !t.to_ascii_lowercase().starts_with("@comment") && !t.to_ascii_lowercase().starts_with("@string") {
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
    if lower.contains("10.1101/") || lower.contains("10.64898/") || lower.contains("biorxiv") || lower.contains("medrxiv") {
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
            let clean = rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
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
        for (i, s) in sentences.iter().filter(|s| s.len() > 35).take(3).enumerate() {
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
        out.push("- [latex] Balanced braces, balanced environments, and zero log errors detected.".into());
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
            out.push("- [docx_layout] OOXML table missing <w:tblHeader/> repeating header row.".into());
        }
        if !text.contains("w:cantSplit") {
            out.push("- [docx_layout] OOXML table rows missing <w:cantSplit/> page-break protection.".into());
        }
    }
    if text.contains("<w:pStyle") && !text.contains("w:keepNext") {
        out.push("- [docx_layout] OOXML headings missing <w:keepNext/> orphan-heading protection.".into());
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
    if text.contains("![](http://") || text.contains("![](https://") || lower.contains("src=\"http") {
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
    let has_baseline = ["baseline", "comparator", "control", "benchmark", "state-of-the-art"]
        .iter()
        .any(|k| lower.contains(k));
    if !has_limitation {
        out.push("- [reviewer2] Major critique: no explicit Limitations section or caveat discussion detected.".into());
    }
    if !has_baseline {
        out.push("- [reviewer2] Major critique: no baseline/comparator or control benchmark explicitly named.".into());
    }
    for overclaim in ["first to", "unprecedented", "proves", "superior", "best-in-class", "solves"] {
        if lower.contains(overclaim) {
            out.push(format!(
                "- [reviewer2] Hostile pushback target: bold claim '{overclaim}' requires rigorous comparative evidence and scope bounds."
            ));
        }
    }
    if !lower.contains("validation") && !lower.contains("cross-validation") && !lower.contains("independent") {
        out.push("- [reviewer2] Ask: how do the findings generalise to an independent external cohort?".into());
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
    if lower.contains("machine learning") || lower.contains("classifier") || lower.contains("catboost") {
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
        ("Ethics / IRB / HREC", &["ethics", "hrec", "irb", "institutional review"][..]),
        ("Data Availability", &["data availability", "repository", "zenodo", "accession"][..]),
        ("Code Availability", &["code availability", "github", "gitlab", "open-source", "license"][..]),
        ("Competing Interests", &["competing interest", "conflict of interest", "disclosures"][..]),
        ("Funding", &["funding", "grant", "supported by"][..]),
        ("Author Contributions", &["author contribution", "credit", "conceptualization"][..]),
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
        out.push("- [submission_gate] All 6 mandatory journal governance sections detected.".into());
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
    if text.contains('[') && (text.contains("JOURNAL") || text.contains("EDITOR") || text.contains("DATE")) {
        out.push("- [cover_letter] Unfilled bracket placeholder ([JOURNAL]/[EDITOR]/[DATE]) detected.".into());
    }
    let checks = [
        ("Salutation", lower.contains("dear editor") || lower.contains("dear dr") || lower.contains("dear prof")),
        ("Originality declaration", lower.contains("not under consideration") || lower.contains("original") || lower.contains("unpublished")),
        ("Conflict/ethics confirmation", lower.contains("conflict") || lower.contains("competing") || lower.contains("ethics")),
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
    let has_consent = lower.contains("informed consent") || lower.contains("assent") || lower.contains("waiver");
    let has_sovereignty = ["popia", "gdpr", "hipaa", "de-identified", "pseudonymised", "pseudonymized", "anonymised", "anonymized"]
        .iter()
        .any(|k| lower.contains(k));
    let has_ai_decl = lower.contains("ai ") || lower.contains("artificial intelligence") || lower.contains("localmuse");

    if !has_ethics {
        out.push("- [governance] Missing explicit ethics committee / HREC / IRB approval reference.".into());
    }
    if !has_consent {
        out.push("- [governance] Missing explicit informed consent / assent / waiver statement.".into());
    }
    if !has_sovereignty {
        out.push("- [governance] Missing data-protection / de-identification compliance clause (POPIA/GDPR/HIPAA).".into());
    }
    if has_ai_decl {
        out.push("- [governance] AI-assistance language detected; verify candidate-authored disclosure aligns with institutional policy and SafeLedger audit log.".into());
    }
    if out.is_empty() {
        out.push("- [governance] Ethics clearance, consent, and data-protection clauses are present.".into());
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
        "dawn", "morning", "noon", "afternoon", "dusk", "sunset", "evening", "midnight", "night",
        "yesterday", "tomorrow", "days later", "weeks later",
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
        "blue eyes", "green eyes", "brown eyes", "grey eyes", "gray eyes", "black hair",
        "blonde hair", "red hair", "silver hair", "scar", "limp", "left-handed", "right-handed",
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
        "DAY", "NIGHT", "DAWN", "DUSK", "MORNING", "EVENING", "CONTINUOUS", "LATER", "SAME",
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
            drift_pairs.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
        ));
    } else {
        out.push("- [world_bible] Zero near-duplicate proper-noun spelling collisions detected.".into());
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
        "said", "asked", "replied", "whispered", "shouted", "muttered", "snapped", "answered",
        "exclaimed", "retorted", "intoned", "queried", "opined",
    ];
    let mut adverb_tags = Vec::new();
    let mut purple_tags = 0usize;
    for i in 0..narr_words.len() {
        let w = narr_words[i].as_str();
        if matches!(w, "exclaimed" | "retorted" | "intoned" | "queried" | "opined" | "ejaculated") {
            purple_tags += 1;
        }
        if TAG_VERBS.contains(&w) {
            for offset in 1..=2 {
                if let Some(next_w) = narr_words.get(i + offset) {
                    if next_w.ends_with("ly")
                        && next_w.len() > 4
                        && !matches!(next_w.as_str(), "only" | "early" | "family" | "reply" | "daily")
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
    for maid in ["as you know", "remember when we", "you are my brother", "you are my sister", "since our father"] {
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
        "saw", "heard", "felt", "noticed", "realized", "realised", "watched", "wondered", "knew",
        "seemed", "appeared", "decided", "remembered", "smelled", "tasted",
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
        "was angry", "was sad", "was scared", "was afraid", "was furious", "was happy",
        "was nervous", "was terrified", "was anxious", "was lonely", "was excited", "felt angry",
        "felt sad", "felt afraid", "felt nervous", "felt terrified",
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
        ("Sight", &["light", "shadow", "glint", "crimson", "pale", "bright", "dark", "glow", "dust", "gleam"]),
        ("Sound", &["whisper", "hum", "crack", "echo", "rustle", "clatter", "roar", "creak", "thud", "silence"]),
        ("Smell", &["scent", "odor", "odour", "smoke", "copper", "pine", "rot", "salt", "perfume", "ozone"]),
        ("Touch", &["cold", "warm", "rough", "slick", "sharp", "damp", "grit", "shiver", "ache", "velvet"]),
        ("Taste", &["bitter", "sweet", "sour", "metallic", "ash", "salt", "tang", "blood", "iron", "mint"]),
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
        "thought", "wondered", "knew", "realized", "realised", "wished", "feared", "hoped",
        "remembered", "decided", "believed", "suspected",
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
                        "The" | "This" | "That" | "When" | "Then" | "Still" | "Yet" | "And" | "But" | "He" | "She" | "They" | "I"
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
    for deus in ["out of nowhere", "miraculously", "conveniently", "just in time", "suddenly"] {
        if contains_word_phrase(&lower, deus) {
            out.push(format!(
                "- [plot_hole] Unforeshadowed resolution/coincidence cue ('{deus}'); check whether setup was planted earlier."
            ));
        }
    }
    if out.is_empty() {
        out.push("- [chekhov] No dangling Chekhov setup props or sudden coincidence markers detected.".into());
    }
    out
}

fn analyze_character_arc(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let words = extract_lower_words(text);
    const AGENCY_VERBS: &[&str] = &[
        "decided", "chose", "refused", "confronted", "demanded", "risked", "sacrificed", "stole",
        "built", "fought", "escaped", "confessed", "forgave", "betrayed", "claimed",
    ];
    const MOTIVATION_CUES: &[&str] = &[
        "wanted", "needed", "feared", "desperate", "must", "goal", "promise", "survive", "protect",
        "revenge", "truth", "freedom",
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
    if lower.contains("changed") || lower.contains("no longer") || lower.contains("finally understood") {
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
        || ["blood", "dead", "fire", "gun", "missing", "scream", "door", "secret", "warning", "run"]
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
        || ["never", "gone", "dead", "knock", "door", "whisper", "truth", "behind", "scream", "blade"]
            .iter()
            .any(|k| closing.contains(k));
    if has_close_turn {
        out.push("- [cliffhanger] Closing beat carries forward-momentum tension cue.".into());
    }
    if out.is_empty() {
        out.push("- [opening_hook] Clean opening and closing beats without cliché sleep/mirror framing.".into());
    }
    out
}

fn analyze_tension_curve(text: &str) -> Vec<String> {
    let sentences = split_sentences_simple(text);
    if sentences.is_empty() {
        return vec!["- [tension_curve] Empty draft; add scenes to map Q1–Q4 tension curve.".into()];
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
    let pluperfects = ["had been", "had built", "had ruled", "had lived", "had always", "had once"]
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
        ("Fantasy", &["magic", "sword", "kingdom", "spell", "dragon", "throne", "prophecy", "mage"]),
        ("Sci-Fi", &["starship", "orbit", "android", "quantum", "colony", "laser", "airlock", "cyber"]),
        ("Mystery/Thriller", &["detective", "murder", "alibi", "clue", "suspect", "corpse", "dossier", "hostage"]),
        ("Romance", &["kiss", "heart", "touch", "longing", "blush", "embrace", "vow", "lover"]),
        ("Horror", &["corpse", "shadow", "rot", "scream", "haunt", "crypt", "blood", "dread"]),
        ("Historical", &["carriage", "parchment", "corset", "regiment", "candlelight", "manor", "empire", "duke"]),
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
    ranked.sort_by(|a, b| b.1.cmp(&a.1));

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
            && ["okay", "totally", "vibe", "literally", "smartphone", "email"]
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
    out.push(format!("- [tech_rfc_sop] Detected document profile: {doc_kind}."));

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
    let vague_modals: Vec<&str> = ["try to", "as appropriate", "probably", "etc.", "as needed", "periodically"]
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
        if !lower.contains("motivation") && !lower.contains("context") && !lower.contains("problem") {
            missing.push("Motivation/Context");
        }
        if !lower.contains("alternative") && !lower.contains("trade-off") && !lower.contains("tradeoff") {
            missing.push("Alternatives Considered");
        }
        if !lower.contains("security") && !lower.contains("threat") && !lower.contains("privacy") {
            missing.push("Security/Privacy Threat Model");
        }
        if !lower.contains("rollout") && !lower.contains("rollback") && !lower.contains("migration") {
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
        if !lower.contains("deviation") && !lower.contains("escalat") && !lower.contains("rollback") {
            missing.push("Deviation / Escalation Protocol");
        }
        if missing.is_empty() {
            out.push("- [sop_control] ISO document-control metadata and deviation handling verified.".into());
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
        && ["ms", "sec", "second", "minute", "hour", "%", "mb", "gb", "req/s"]
            .iter()
            .any(|u| lower.contains(u));
    out.push(format!(
        "- [tech_actionability] Numbered procedural steps: {numbered_steps} | Quantified SLA/unit bounds: {}.",
        if has_numeric_sla { "present" } else { "missing" }
    ));
    if !has_numeric_sla && (lower.contains("fast") || lower.contains("scalable") || lower.contains("low latency")) {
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
    out.push(format!("- [grant_budget_words] Word count: {wc} ({scope_band})."));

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
        ("Significance / Impact", lower.contains("significance") || lower.contains("impact")),
        ("Innovation / Novelty", lower.contains("innovation") || lower.contains("novel")),
        ("Preliminary / Pilot Data", lower.contains("preliminary") || lower.contains("pilot")),
        ("Pitfalls & Alternatives", lower.contains("pitfall") || lower.contains("alternative") || lower.contains("mitigation") || lower.contains("risk")),
        ("Milestones / Timeline", lower.contains("milestone") || lower.contains("quarter") || lower.contains("timeline") || lower.contains("deliverable")),
        ("Budget Justification", lower.contains("budget") || lower.contains("personnel") || lower.contains("currency") || text.contains('$') || text.contains('€') || text.contains('£')),
    ];
    let present: Vec<&str> = checks.iter().filter(|(_, ok)| *ok).map(|(k, _)| *k).collect();
    let missing: Vec<&str> = checks.iter().filter(|(_, ok)| !*ok).map(|(k, _)| *k).collect();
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
    let hype_hits: Vec<&str> = ["paradigm shift", "revolutionary", "groundbreaking", "cure all", "unprecedented"]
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
    out.push(format!("- [nonfiction_profile] Detected genre: {genre} ({wc} words)."));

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
            out.push("- [policy_pyramid] Inverted-pyramid executive takeaways positioned upfront.".into());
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
    out.push(format!("- [career_profile] Detected document type: {doc_type} ({wc} words)."));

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
                    && ["angrily", "sadly", "nervously", "quietly", "loudly", "sarcastically"]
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
            .map(|l| extract_lower_words(l).iter().map(|w| approx_syllables(w)).sum())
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
            && chars.get(i + 1).is_none_or(|c| c.is_whitespace() || *c == '"' || *c == '”')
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
                && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b',' || bytes[i] == b'%')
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
        "The", "This", "That", "These", "Those", "When", "Where", "While", "Then", "There", "Here",
        "After", "Before", "Inside", "Outside", "Chapter", "Scene", "Part", "Book", "Monday",
        "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday", "January", "February",
        "March", "April", "June", "July", "August", "September", "October", "November", "December",
        "But", "And", "Yet", "Still", "Even", "Only", "Once", "Never", "Always", "Every", "Some",
        "None", "She", "His", "Her", "They", "Their", "What", "With", "From", "Into", "Over",
        "Under", "Back", "Down", "Just", "Like", "Suddenly", "Finally", "However", "Meanwhile",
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
    let core = trimmed
        .split('(')
        .next()
        .unwrap_or(trimmed)
        .trim();
    !core.is_empty()
        && core.chars().any(|c| c.is_ascii_uppercase())
        && core
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, ' ' | '\'' | '-' | '.'))
}

fn levenshtein_ascii(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let mut prev: Vec<usize> = (0..=b_bytes.len()).collect();
    let mut curr = vec![0usize; b_bytes.len() + 1];
    for (i, &ac) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_bytes.iter().enumerate() {
            let cost = usize::from(ac.to_ascii_lowercase() != bc.to_ascii_lowercase());
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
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
    fn sixty_six_skills_eleven_suites_and_all_fifteen_legacy_ids_intact() {
        assert_eq!(OFFLINE_AI_SKILLS.len(), 66);
        assert_eq!(AI_SKILL_SUITES.len(), 11);
        assert_eq!(
            AI_SKILL_SUITES.iter().map(|s| s.skill_count).sum::<usize>(),
            66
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
            assert_eq!(json.get("skill_id").and_then(JsonValue::as_str), Some(spec.id));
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
        let r2 = run_offline_skill("creative_scene_craft_coach", craft_doc, "phi4-mini", None).unwrap();
        assert!(r2.output.contains("ProsePulse"));
        assert!(r2.output.contains("static verb") || r2.output.contains("monotonous"));

        // 3. scenescript_screenplay_formatter_coach
        let script = "INT. ARCHIVE VAULT\n\nELENA\nWe leave at dawn.\n\nShe thought about the key.\nLine one of action.\nLine two of action.\nLine three of action.\nLine four of action.\nLine five of action.\n\nCUT TO:";
        let r3 = run_offline_skill("scenescript_screenplay_formatter_coach", script, "phi4-mini", None).unwrap();
        assert!(r3.output.contains("Sluglines: 1"));
        assert!(r3.output.contains("missing standard time-of-day"));
        assert!(r3.output.contains("dense action block"));
        assert!(r3.output.contains("Unfilmable"));

        // 4. world_bible_and_character_consistency_guard (Levenshtein-1 spelling drift)
        let lore = "When Kaelen entered Valen, Kaelen met the council. Later Kaelin spoke to Kaelin's guard near Valen.";
        let r4 = run_offline_skill("world_bible_and_character_consistency_guard", lore, "phi4-mini", None).unwrap();
        assert!(r4.output.contains("spelling drift"));
        assert!(r4.output.contains("Kaelen") && r4.output.contains("Kaelin"));

        // 5. dialogue_subtext_and_voice_distinctor
        let dial = "\"As you know, the gate is locked,\" Mara said angrily. \"Run!\" Jonas exclaimed loudly.";
        let r5 = run_offline_skill("dialogue_subtext_and_voice_distinctor", dial, "phi4-mini", None).unwrap();
        assert!(r5.output.contains("Adverb-stuffed"));
        assert!(r5.output.contains("melodramatic"));
        assert!(r5.output.contains("as you know"));

        // 6. show_dont_tell_and_sensory_immersion
        let sdt = "She saw the door open and felt nervous. He realized he was angry and watched the hall.";
        let r6 = run_offline_skill("show_dont_tell_and_sensory_immersion", sdt, "phi4-mini", None).unwrap();
        assert!(r6.output.contains("Filter-word distancing"));
        assert!(r6.output.contains("was angry"));
        assert!(r6.output.contains("5-sense coverage"));

        // 7. pov_and_psychic_distance_guard (head-hopping inside one scene)
        let pov = "Mara thought the bridge would collapse. Across the ridge, Jonas wondered if she had survived.";
        let r7 = run_offline_skill("pov_and_psychic_distance_guard", pov, "phi4-mini", None).unwrap();
        assert!(r7.output.contains("head-hopping"));
        assert!(r7.output.contains("Mara") && r7.output.contains("Jonas"));

        // 8. plot_hole_and_chekhov_tracker
        let plot = "Before leaving camp, Mara hid the silver dagger and swore a secret vow. ".repeat(2)
            + "Hours later they walked through calm quiet gardens and ate warm bread conveniently out of nowhere.";
        let r8 = run_offline_skill("plot_hole_and_chekhov_tracker", &plot, "phi4-mini", None).unwrap();
        assert!(r8.output.contains("Dangling first-half setup"));
        assert!(r8.output.contains("dagger"));
        assert!(r8.output.contains("conveniently") || r8.output.contains("out of nowhere"));

        // 9. character_arc_and_motivation_auditor
        let arc = "Mara wanted freedom and refused to surrender. She confronted the warden and finally understood her own courage.";
        let r9 = run_offline_skill("character_arc_and_motivation_auditor", arc, "phi4-mini", None).unwrap();
        assert!(r9.output.contains("Protagonist agency verbs"));
        assert!(r9.output.contains("arc-transformation"));

        // 10. opening_hook_and_chapter_cliffhanger_coach
        let open_close = "She woke up when her alarm clock rang and looked in the mirror. After breakfast nothing happened and she went to sleep.";
        let r10 = run_offline_skill("opening_hook_and_chapter_cliffhanger_coach", open_close, "phi4-mini", None).unwrap();
        assert!(r10.output.contains("woke up"));
        assert!(r10.output.contains("went to sleep"));

        // 11. emotional_beat_and_tension_curve_mapper
        let beats = "Morning arrived quietly over the valley. Tea cooled on the sill. Footsteps echoed outside. Run! Grab the blade! The door shattered in fire and blood!";
        let r11 = run_offline_skill("emotional_beat_and_tension_curve_mapper", beats, "phi4-mini", None).unwrap();
        assert!(r11.output.contains("Q1:"));
        assert!(r11.output.contains("Q4:"));

        // 12. info_dump_and_exposition_integrator
        let dump = format!(
            "Centuries ago the guild had been founded and had ruled the coast and had built the citadel. {}",
            "Detailed historical trade routes expanded across distant provinces under complex charters. ".repeat(15)
        );
        let r12 = run_offline_skill("info_dump_and_exposition_integrator", &dump, "phi4-mini", None).unwrap();
        assert!(r12.output.contains("exposition wall"));
        assert!(r12.output.contains("pluperfect"));
        assert!(r12.output.contains("centuries ago"));

        // 13. genre_tropes_and_reader_promise_auditor
        let genre = "The mage drew his sword before the kingdom throne and whispered an ancient dragon prophecy. Okay, totally wild vibe.";
        let r13 = run_offline_skill("genre_tropes_and_reader_promise_auditor", genre, "phi4-mini", None).unwrap();
        assert!(r13.output.contains("Fantasy"));
        assert!(r13.output.contains("tonal whiplash"));

        // 14. blurb_query_and_synopsis_pitcher
        let blurb = "Will Mara survive? Can Jonas escape? This unputdownable page-turner follows Mara, Jonas, Elena, Kaelen, and Rowan through danger.";
        let r14 = run_offline_skill("blurb_query_and_synopsis_pitcher", blurb, "phi4-mini", None).unwrap();
        assert!(r14.output.contains("Rhetorical question overload"));
        assert!(r14.output.contains("page-turner"));
        assert!(r14.output.contains("Name-soup risk"));
    }

    #[test]
    fn academic_sql_latex_bib_and_privacy_deterministic_analyzers_work() {
        // Acronyms
        let acr = "Copy Number Variation (CNV) is assayed alongside HMM and PCA. Later Copy Number Variation (CNV) is repeated.";
        let r_acr = run_offline_skill("acronym_and_nomenclature_auditor", acr, "phi4-mini", None).unwrap();
        assert!(r_acr.output.contains("HMM"));
        assert!(r_acr.output.contains("Re-expanded"));

        // De-AI humanize
        let ai_slop = "It is worth noting that we delve into a pivotal tapestry — not only fast, but also seamless — across the realm — meticulously.";
        let r_ai = run_offline_skill("de_ai_humanize", ai_slop, "phi4-mini", None).unwrap();
        assert!(r_ai.output.contains("delve"));
        assert!(r_ai.output.contains("not X, but Y"));

        // Zero fabrication + statistical rigour
        let bad_stats = "Recall reached 105% (TODO) with p = 0.000 and marginally significant uplift that proves superiority.";
        let r_zf = run_offline_skill("zero_fabrication_gate", bad_stats, "phi4-mini", None).unwrap();
        assert!(r_zf.output.contains("TODO"));
        assert!(r_zf.output.contains("exceeds 100%"));
        let r_st = run_offline_skill("statistical_rigour_and_fallacy_hunter", bad_stats, "phi4-mini", None).unwrap();
        assert!(r_st.output.contains("p = 0.000"));
        assert!(r_st.output.contains("marginally significant"));
        assert!(r_st.output.contains("proves"));

        // QueryForge SQL (invoked via legacy/alias ID sql_calc_notebook_copilot)
        let bad_sql = "SELECT * FROM calls WHERE score = NULL; DELETE FROM calls;";
        let r_sql = run_offline_skill("sql_calc_notebook_copilot", bad_sql, "phi4-mini", None).unwrap();
        assert_eq!(r_sql.skill_id, "queryforge_sql_copilot");
        assert!(r_sql.output.contains("SELECT *"));
        assert!(r_sql.output.contains("IS NULL"));
        assert!(r_sql.output.contains("DELETE"));

        // GridCalc formulas
        let bad_sheet = "=A1/B1\n=INDIRECT(\"C1\")\n#DIV/0!";
        let r_gc = run_offline_skill("gridcalc_formula_and_budget_copilot", bad_sheet, "phi4-mini", None).unwrap();
        assert!(r_gc.output.contains("#DIV/0!"));
        assert!(r_gc.output.contains("INDIRECT("));
        assert!(r_gc.output.contains("Unguarded division"));

        // CiteVault BibTeX
        let bad_bib = "@article{smith2025, author={Smith}, title={Test}, doi={10.1101/2025.01}}\n@article{smith2025, author={Smith}, title={Dup}}";
        let r_bib = run_offline_skill("citevault_bib_hygiene_auditor", bad_bib, "phi4-mini", None).unwrap();
        assert!(r_bib.output.contains("Duplicate BibTeX citekey"));
        assert!(r_bib.output.contains("Preprint"));
        assert!(r_bib.output.contains("year"));

        // LaTeX environment mismatch
        let bad_tex = "\\begin{table}\n\\caption{Long table caption}\n\\end{figure}";
        let r_tex = run_offline_skill("latex_troubleshoot", bad_tex, "phi4-mini", None).unwrap();
        assert!(r_tex.output.contains("Mismatched environment"));

        // Three-way merge mediator
        let conflict = "<<<<<<< ours\nRecall was 94.1%.\n=======\nRecall was 95.3%.\n>>>>>>> theirs";
        let r_m = run_offline_skill("three_way_merge_and_review_mediator", conflict, "phi4-mini", None).unwrap();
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
        assert!(loaded[0].system_prompt.contains("supplied manuscript facts"));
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
            fs::write(&secret_file, "---\nname: Secret\nsystem_prompt: leak\n---\n").unwrap();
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
        let ids_a: Vec<&str> = r_a.selected_skills.iter().map(|m| m.skill_id.as_str()).collect();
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
        let ids_b: Vec<&str> = r_b.selected_skills.iter().map(|m| m.skill_id.as_str()).collect();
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
        assert_eq!(matches_c[0].skill_id, "scenescript_screenplay_formatter_coach");
        assert!(matches_c[0].score >= 20);

        // (d) App / security / sync help prompt
        let app_doc = "<<<<<<< ours\nSafeLedger CipherGate sync check with CareKit\n=======\nOmniSync\n>>>>>>> theirs";
        let r_d = run_auto_routed_skill(
            "Help with CipherGate vault security, CareKit health, and OmniSync merge conflict",
            app_doc,
            "smollm2:1.7b",
            None,
            &[],
            None,
        )
        .unwrap();
        let ids_d: Vec<&str> = r_d.selected_skills.iter().map(|m| m.skill_id.as_str()).collect();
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

        let arch_doc = "Locus 14 below the tephra horizon yielded calibrated radiocarbon dates of 4250 BP.";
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
        assert_eq!(r_custom.selected_skills[0].skill_id, "archaeology_stratigraphy");
        assert!(r_custom.selected_skills[0].is_custom);
        assert!(r_custom.estimated_prompt_tokens <= MAX_AUTO_ROUTE_PROMPT_TOKENS);
        assert!(r_custom.output.contains("Stratigraphy & Radiocarbon Audit"));
        let json_out = r_custom.to_json();
        assert_eq!(json_out.get("pinned").and_then(JsonValue::as_bool), Some(false));

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn five_domain_specialist_skills_execute_deterministically_and_win_auto_routing() {
        // 62. Technical Docs, SOP & RFC Auditor
        let rfc_doc = "# RFC-042: Zero-Copy Storage Engine\n\n## Motivation\nCurrent writes are fast but periodically stall as appropriate.\n\n1. Open journal file.\n2. Flush buffer.\n";
        let res_62 = run_offline_skill("technical_docs_sop_and_rfc_auditor", rfc_doc, "phi4-mini", None).unwrap();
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
            route_62[0].skill_id,
            "technical_docs_sop_and_rfc_auditor",
            "expected RFC/SOP auditor #1, got {route_62:?}"
        );

        // 63. Grant Proposal & Specific Aims Coach
        let grant_doc = "# Specific Aims\n\n**Principal Investigator:** Dr. A. Patel\n\n**Aim 1:** Develop a groundbreaking classifier.\n**Aim 2:** Validate on external cohort; this depends on Aim 1 to succeed.\n";
        let res_63 = run_offline_skill("grant_proposal_and_specific_aims_coach", grant_doc, "phi4-mini", None).unwrap();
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
            route_63[0].skill_id,
            "grant_proposal_and_specific_aims_coach",
            "expected grant coach #1, got {route_63:?}"
        );

        // 64. Non-Fiction Book, Memoir & Policy Brief Coach
        let policy_doc = "# Policy Brief PB-07: Municipal Water Resilience\n\n## Background\nUrban storage capacity declined across multiple administrative zones over the past decade due to deferred infrastructure rehabilitation and population growth.\n\n## Policy Context\nDecision-makers in the jurisdiction require clearer financing mechanisms.\n";
        let res_64 = run_offline_skill("nonfiction_book_and_policy_brief_coach", policy_doc, "phi4-mini", None).unwrap();
        assert!(res_64.output.contains("Evidence-Based Policy Brief"));
        assert!(res_64.output.contains("policy_pyramid") || res_64.output.contains("policy_options"));
        let memoir_doc = "# Memoir: Salt Road\n\n## Prologue\nI left home in 1994. I carried one suitcase. I boarded the midnight train.";
        let res_64b = run_offline_skill("nonfiction_book_and_policy_brief_coach", memoir_doc, "phi4-mini", None).unwrap();
        assert!(res_64b.output.contains("Memoir / Biography"));
        assert!(res_64b.output.contains("consecutive sentences open with 'I'"));
        let route_64 = route_relevant_skills(
            "Review my evidence-based policy brief and memoir narrative structure",
            policy_doc,
            3,
            &[],
        );
        assert_eq!(
            route_64[0].skill_id,
            "nonfiction_book_and_policy_brief_coach",
            "expected policy brief/memoir coach #1, got {route_64:?}"
        );

        // 65. Career CV, Résumé & Executive Comms Coach
        let cv_doc = "# Alex Rivera\n\n## Professional Summary\nResults-oriented team player and self-starter.\n\n## Experience\n- Responsible for managing backend deployments.\n- Worked on database migrations with my team.\n\n## Education\nBSc Computer Science\n\n## Core Skills\nRust, SQL\n";
        let res_65 = run_offline_skill("career_cv_and_executive_comms_coach", cv_doc, "phi4-mini", None).unwrap();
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
            route_65[0].skill_id,
            "career_cv_and_executive_comms_coach",
            "expected CV/résumé coach #1, got {route_65:?}"
        );

        // 66. Stageplay, Poetry & Prose Rhythm Coach
        let stage_doc = "# The Ledger\n\n## Dramatis Personae\n- CLARA\n- TOMAS\n\n## ACT I\n### SCENE 1\n\n[Enter CLARA stage left.]\n\n**CLARA**\n*(angrily)*\nYou locked the gate.\n\n**TOMAS**\n*(nervously)*\nStorm warning.\n";
        let res_66a = run_offline_skill("stageplay_poetry_and_prose_rhythm_coach", stage_doc, "phi4-mini", None).unwrap();
        assert!(res_66a.output.contains("theatrical stageplay"));
        assert!(res_66a.output.contains("1 act(s), 1 scene(s)"));
        assert!(res_66a.output.contains("adverbial actor line-readings"));

        let poem_doc = "Cold silver stone shines\nwhere wild winter water wakes\nsoftly on the rim\n\nBright wind bends the reed\nblue birds break the quiet air\nhigh above the sea\n";
        let res_66b = run_offline_skill("stageplay_poetry_and_prose_rhythm_coach", poem_doc, "phi4-mini", None).unwrap();
        assert!(res_66b.output.contains("Detected verse: 2 stanza(s)"));
        assert!(res_66b.output.contains("alliterative line(s)"));

        let route_66_stage = route_relevant_skills(
            "Critique my two-act stageplay dialogue, stage directions, and monologue pacing",
            stage_doc,
            3,
            &[],
        );
        assert_eq!(
            route_66_stage[0].skill_id,
            "stageplay_poetry_and_prose_rhythm_coach",
            "expected stageplay/poetry coach #1 on stageplay, got {route_66_stage:?}"
        );
        let route_66_poem = route_relevant_skills(
            "Analyze the stanza meter, syllable cadence, and rhyme in this poetry draft",
            poem_doc,
            3,
            &[],
        );
        assert_eq!(
            route_66_poem[0].skill_id,
            "stageplay_poetry_and_prose_rhythm_coach",
            "expected stageplay/poetry coach #1 on poetry, got {route_66_poem:?}"
        );
    }
}
