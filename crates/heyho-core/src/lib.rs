//! **`heyho-core` Foundation Crate** — Crash-Safe Storage, Cryptography, Archives & Domain Models.
//!
//! - **Crate / Layer:** `heyho-core` (Core Storage, Security, Collaboration & Narrative Foundation)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Strictly user-space rootless execution (`enforce_rootless_unprivileged`);
//!   module-level `#![forbid(unsafe_code)]` on `bootstrap`, `chacha20_poly1305`, `collab`,
//!   `flashcards`, `kanban`, `knowledge_graph`, `provenance`, `snowflake`, and `ywriter`, with
//!   strictly scoped `unsafe` confined solely to volatile secret zeroization (`sha256`, `vault`)
//!   and minimal OS process/file-replace FFI (`fs_safe`, `lock`, `vault`).
//! - **Key Public APIs:** `binder` (`QuillBinder` / `Atlas Explorer`), `bootstrap` (`RigCheck`
//!   rootless runtime detection & verified opt-in TeX/AI bootstrap plans), `chacha20_poly1305`
//!   (RFC 8439 AEAD), `collab` (`RelaySync` / `ChronoDiff`), `vault` (`CipherGate` / `ShieldScan`), `versioning` / `fs_safe` / `lock` (`SafeLedger`),
//!   `provenance` (`ProofSeal`), `knowledge_graph` (`NexusGraph`), `flashcards` (`MemoDeck`),
//!   `kanban` (`TrackBoard`), `snowflake` (`FractalPlan` / `ArcBoard` / `ProsePulse`),
//!   `ywriter` (`CastBook`), `planning`, `search`, `lan_i18n`, `zip`, `deflate`, `sha256`, `crc32`,
//!   `json`, `xml`, `error`.
//!
//! Umbrella crate exporting every zero-dependency primitive shared by `heyho-formats`,
//! `heyho-engines`, `heyho-cli`, and the optional `src-tauri` desktop shell.

pub mod binder;
pub mod bootstrap;
pub mod chacha20_poly1305;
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

pub use bootstrap::{
    detect_runtimes, detect_runtimes_with_roots, execute_bootstrap_plan, plan_ai_bootstrap,
    plan_ai_bootstrap_in, plan_tex_bootstrap, plan_tex_bootstrap_in, user_data_root,
    validate_sha256_hex, verify_and_stage_local_artifact, verify_artifact_sha256, AiBackend,
    BootstrapExecOptions, BootstrapExecResult, BootstrapPlan, RuntimeDetectionReport, RuntimeProbe,
    TexEngine, TurboEcoProfile, DEFAULT_TURBO_ECO_MODEL, RUNTIME_PROBED_TOOLS,
};
pub use chacha20_poly1305::{
    aead_decrypt, aead_encrypt, aead_open, aead_seal, chacha20_block, chacha20_xor,
    chacha20_xor_in_place, poly1305_key_gen, poly1305_mac, quarter_round, Poly1305, SecretKey,
    BLOCK_SIZE as CHACHA20_BLOCK_SIZE, KEY_SIZE as CHACHA20_KEY_SIZE, MAX_AEAD_PLAINTEXT_BYTES,
    NONCE_SIZE as CHACHA20_NONCE_SIZE, TAG_SIZE as POLY1305_TAG_SIZE,
};
pub use collab::{
    create_review_bundle, merge_three_way, merge_three_way_labeled, open_review_bundle_encrypted,
    parse_and_validate_pairing_ip, read_review_bundle_file, seal_review_bundle_encrypted,
    validate_pairing_ip, verify_review_bundle, write_review_bundle_file, LanPairingResponse,
    LanPairingSession, MergeConflict, OmniSyncPairing, PairedPeerGrant, ReviewBundle, ReviewChange,
    ReviewComment, ThreeWayMergeResult, DEFAULT_PAIRING_TTL_SECS, MAX_PAIRING_ATTEMPTS,
    MAX_PAIRING_TTL_SECS, REVIEW_BUNDLE_ENCRYPTED_MAGIC, REVIEW_BUNDLE_SCHEMA,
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
    backoff_secs_for_attempt, csprng_bytes, decrypt_vault_bytes_with_aad, decrypt_vault_v2_aead,
    derive_ciphergate_v2_subkeys, derive_vault_v2_aead_key, encrypt_vault_bytes_v2,
    encrypt_vault_bytes_v2_with_iters, encrypt_vault_v2_aead, encrypt_vault_v2_aead_with_iters,
    enforce_rootless_unprivileged, hkdf_expand, hkdf_extract, hkdf_sha256, inspect_vault_envelope,
    parse_vault_v2_aead_header, scan_phishing_and_scam_links, seal_path_to_vault_v2,
    seal_path_to_vault_v2_aead, unseal_vault_to_dir_with_aad, validate_rootless_environment,
    GateVerifyOutcome, PhishingCategory, PhishingFinding, ProjectGateConfig, ProjectGateStatus,
    ProjectPasswordGate, VaultEnvelopeInfo, VaultV2AeadHeader, CIPHERGATE_V2_ENC_INFO,
    CIPHERGATE_V2_MAC_INFO, HHVAULT2_AEAD_INFO_PREFIX, HKDF_MAX_OUTPUT_LEN, MIN_GATE_PASSWORD_LEN,
    MIN_VAULT_V2_PBKDF2_ITERS, PROJECT_GATE_FILE, PROJECT_GATE_KDF, PROJECT_GATE_VERSION,
    VAULT_V2_AEAD_TAG_SIZE, VAULT_V2_CIPHER_CHACHA20_POLY1305, VAULT_V2_FORMAT_VERSION,
    VAULT_V2_HEADER_SIZE, VAULT_V2_KDF_PBKDF2_SHA256, VAULT_V2_MAGIC, VAULT_VERSION_V2,
};
pub use versioning::{recover_incomplete_wal, WalRecoveryReport, WalTransaction};
pub use ywriter::{
    export_yw7_xml, import_yw7_xml, scene_status_breakdown, CastBook, CastBookProject,
    ChapterSheet, CharacterSheet, ItemSheet, LocationSheet, SceneCard, SceneStatus,
};
