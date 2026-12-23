//! Core crash-safe storage, cryptography, JSON/XML, hardened ZIP,
//! multi-file Binder projects, WAL crash recovery, Okapi BM25 search,
//! CastBook (`.yw7`), FractalPlan, ArcBoard, ProsePulse, NexusGraph,
//! MemoDeck, TrackBoard, and ProofSeal provenance for `hey-ho`.
//!
//! Zero external dependencies — built strictly on Rust `std`.

pub mod binder;
pub mod collab;
pub mod crc32;
pub mod deflate;
pub mod error;
pub mod flashcards;
pub mod fs_safe;
pub mod json;
pub mod kanban;
pub mod knowledge_graph;
pub mod lan_i18n;
pub mod lock;
pub mod planning;
pub mod provenance;
pub mod search;
pub mod sha256;
pub mod snowflake;
pub mod vault;
pub mod versioning;
pub mod xml;
pub mod ywriter;
pub mod zip;

pub use collab::{
    create_review_bundle, merge_three_way, merge_three_way_labeled, open_review_bundle_encrypted,
    parse_and_validate_pairing_ip, read_review_bundle_file, seal_review_bundle_encrypted,
    validate_pairing_ip, verify_review_bundle, write_review_bundle_file, LanPairingResponse,
    LanPairingSession, MergeConflict, OmniSyncPairing, PairedPeerGrant, ReviewBundle,
    ReviewChange, ReviewComment, ThreeWayMergeResult, DEFAULT_PAIRING_TTL_SECS,
    MAX_PAIRING_ATTEMPTS, MAX_PAIRING_TTL_SECS, REVIEW_BUNDLE_ENCRYPTED_MAGIC,
    REVIEW_BUNDLE_SCHEMA,
};
pub use error::{HeyHoError, Result};
pub use flashcards::{
    export_apkg_bytes, export_tsv, extract_flashcards, review_card, CardKind, CardReviewState,
    Flashcard, FlashcardDeck, MemoDeck,
};
pub use fs_safe::{atomic_write, atomic_write_bytes, safe_join};
pub use kanban::{
    calculate_deadline_countdown, days_between_dates, render_gantt_svg, CardPriority,
    DeadlineCountdown, DeadlineUrgency, GanttMilestone, KanbanBoard, KanbanCard, KanbanColumn,
    TrackBoard, WipWarning,
};
pub use knowledge_graph::{
    extract_inline_tags, extract_wikilinks, generate_unique_zettelkasten_uid,
    generate_zettelkasten_uid, generate_zettelkasten_uid_at, HubNote, KnowledgeGraph, NexusGraph,
    NoteInput, NoteNode, SvgGraphOptions, UnlinkedMention, WikiLink,
};
pub use lock::ProjectLock;
pub use provenance::{
    verify_ledger_chain, verify_receipt, ArtifactFingerprint, BuildReceipt, LedgerVerification,
    ProofSeal, ProofSealLedger, ReceiptVerification, TamperFinding, TamperKind, GENESIS_PREV_HASH,
};
pub use sha256::{sha256_bytes, sha256_file, sha256_hex, Sha256};
pub use snowflake::{
    analyze_chapters_pulse, analyze_prose_pulse, count_syllables, render_arcboard_svg, ActMarker,
    ArcBoard, ArcTimeline, BeatCard, ChapterPacingPoint, FractalPlan, FractalStepStatus,
    NgramFrequency, PlotTrack, ProsePulse, ProsePulseReport, SentenceLengthDistribution,
    SnowflakeCharacter, SnowflakeCharacterBible, SnowflakeProject, SnowflakeSceneRow,
    TimelineContinuityIssue, WritingSession, WritingStreakReport, WritingStreakTracker,
};
pub use vault::{
    backoff_secs_for_attempt, csprng_bytes, derive_ciphergate_v2_subkeys, encrypt_vault_bytes_v2,
    encrypt_vault_bytes_v2_with_iters, enforce_rootless_unprivileged, hkdf_expand, hkdf_extract,
    hkdf_sha256, scan_phishing_and_scam_links, seal_path_to_vault_v2,
    validate_rootless_environment, GateVerifyOutcome, PhishingCategory, PhishingFinding,
    ProjectGateConfig, ProjectGateStatus, ProjectPasswordGate, CIPHERGATE_V2_ENC_INFO,
    CIPHERGATE_V2_MAC_INFO, HKDF_MAX_OUTPUT_LEN, MIN_GATE_PASSWORD_LEN, PROJECT_GATE_FILE,
    PROJECT_GATE_KDF, PROJECT_GATE_VERSION, VAULT_VERSION_V2,
};
pub use versioning::{recover_incomplete_wal, WalRecoveryReport, WalTransaction};
pub use ywriter::{
    export_yw7_xml, import_yw7_xml, scene_status_breakdown, CastBook, CastBookProject,
    ChapterSheet, CharacterSheet, ItemSheet, LocationSheet, SceneCard, SceneStatus,
};
