// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **LexiGuard** — Offline UK/US Spellchecker, Damerau-Levenshtein & Academic Prose Auditor.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; 100% offline in-memory dictionary and deterministic prose rules with zero network requests, zero subprocesses, and Unicode-safe tokenization.
//! - **Key Public APIs:** `SUPPORTED_ENGLISH_LOCALES`, `SpellingMode`, `StyleGuardConfig`, `SpellingSuggestion`, `SpellingFinding`, `ProseSeverity`, `ProseFinding`, `StyleGuardReport`, `damerau_levenshtein`, `UK_US_SPELLING_PAIRS`, `StyleGuardEngine`, `count_syllables`
//!
//! Combines an embedded academic/scientific 5-variant regional English (`en-GB` default, `en-US`,
//! `en-IN`, `en-AU`, `en-ZA`) lexicon, Optimal String Alignment Damerau-Levenshtein suggestions
//! (`distance <= 2`), passive-chain/zombie-noun/AI-cliche/weasel prose auditing, and Flesch
//! Reading Ease, Flesch-Kincaid Grade, and Gunning Fog metrics.

use heyho_core::json::JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Supported regional English variants (`en-GB` UK English default, plus US, IN, AU, ZA).
pub const SUPPORTED_ENGLISH_LOCALES: [&str; 5] = ["en-GB", "en-US", "en-IN", "en-AU", "en-ZA"];

/// Target regional English dialect for **LexiGuard** spelling & lexical verification.
/// Defaults to UK English (`SpellingMode::Uk` / `en-GB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SpellingMode {
    /// UK English (`en-GB`, Default) — Commonwealth `-ise`/`-our`/`-re`/`-ogue`/`-ll-`.
    #[default]
    Uk,
    /// American English (`en-US`) — `-ize`/`-or`/`-er`/`-og`/`-l-`.
    Us,
    /// Indian English (`en-IN`) — Commonwealth conventions + Indian academic/institutional lexicon.
    In,
    /// Australian English (`en-AU`) — Commonwealth conventions + Australian lexicon (`program` permitted).
    Au,
    /// South African English (`en-ZA`) — Commonwealth conventions + South African academic/POPIA lexicon.
    Za,
}

impl SpellingMode {
    /// All 5 supported regional English dialect modes.
    pub const ALL: [Self; 5] = [Self::Uk, Self::Us, Self::In, Self::Au, Self::Za];

    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "us" | "en-us" | "american" | "usa" => Self::Us,
            "in" | "en-in" | "indian" | "india" => Self::In,
            "au" | "en-au" | "australian" | "australia" => Self::Au,
            "za" | "en-za" | "south-african" | "sa" => Self::Za,
            _ => Self::Uk,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uk => "en-GB",
            Self::Us => "en-US",
            Self::In => "en-IN",
            Self::Au => "en-AU",
            Self::Za => "en-ZA",
        }
    }

    /// Returns `true` for Commonwealth English variants (`en-GB`, `en-IN`, `en-AU`, `en-ZA`).
    #[must_use]
    pub fn is_commonwealth(self) -> bool {
        !matches!(self, Self::Us)
    }
}

/// Configuration for [`StyleGuardEngine`].
#[derive(Clone, Debug)]
pub struct StyleGuardConfig {
    pub mode: SpellingMode,
    pub max_sentence_words: usize,
    pub max_suggestions: usize,
    pub custom_dictionary: Vec<String>,
}

impl Default for StyleGuardConfig {
    fn default() -> Self {
        Self {
            mode: SpellingMode::Uk,
            max_sentence_words: 40,
            max_suggestions: 5,
            custom_dictionary: Vec::new(),
        }
    }
}

/// Ranked spelling suggestion produced by Damerau-Levenshtein matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpellingSuggestion {
    pub candidate: String,
    pub edit_distance: usize,
}

/// A flagged potentially misspelled token with ranked suggestions (`distance <= 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpellingFinding {
    pub word: String,
    pub line: usize,
    pub suggestions: Vec<SpellingSuggestion>,
}

/// Severity level for deterministic academic prose findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProseSeverity {
    Info,
    Warning,
    Error,
}

impl ProseSeverity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// One deterministic prose/style finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProseFinding {
    pub category: String,
    pub severity: ProseSeverity,
    pub line: usize,
    pub excerpt: String,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Complete **LexiGuard** spelling, prose, and readability audit report.
#[derive(Clone, Debug)]
pub struct StyleGuardReport {
    pub mode: SpellingMode,
    pub word_count: usize,
    pub sentence_count: usize,
    pub syllable_count: usize,
    pub complex_word_count: usize,
    pub avg_sentence_words: f64,
    pub flesch_reading_ease: f64,
    pub flesch_kincaid_grade: f64,
    pub gunning_fog_index: f64,
    pub spelling_findings: Vec<SpellingFinding>,
    pub prose_findings: Vec<ProseFinding>,
    pub passive_count: usize,
    pub passive_chain_count: usize,
    pub zombie_noun_count: usize,
    pub ai_cliche_count: usize,
    pub weasel_word_count: usize,
    pub sentence_wall_count: usize,
    pub repeated_word_count: usize,
    pub dialect_mismatch_count: usize,
}

impl StyleGuardReport {
    /// Serializes the full report to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("engine".into(), JsonValue::String("LexiGuard".into()));
        root.insert("mode".into(), JsonValue::String(self.mode.as_str().into()));
        root.insert(
            "word_count".into(),
            JsonValue::Number(self.word_count as f64),
        );
        root.insert(
            "sentence_count".into(),
            JsonValue::Number(self.sentence_count as f64),
        );
        root.insert(
            "syllable_count".into(),
            JsonValue::Number(self.syllable_count as f64),
        );
        root.insert(
            "complex_word_count".into(),
            JsonValue::Number(self.complex_word_count as f64),
        );
        root.insert(
            "avg_sentence_words".into(),
            JsonValue::Number(round2(self.avg_sentence_words)),
        );
        root.insert(
            "flesch_reading_ease".into(),
            JsonValue::Number(round2(self.flesch_reading_ease)),
        );
        root.insert(
            "flesch_kincaid_grade".into(),
            JsonValue::Number(round2(self.flesch_kincaid_grade)),
        );
        root.insert(
            "gunning_fog_index".into(),
            JsonValue::Number(round2(self.gunning_fog_index)),
        );
        root.insert(
            "passive_count".into(),
            JsonValue::Number(self.passive_count as f64),
        );
        root.insert(
            "passive_chain_count".into(),
            JsonValue::Number(self.passive_chain_count as f64),
        );
        root.insert(
            "zombie_noun_count".into(),
            JsonValue::Number(self.zombie_noun_count as f64),
        );
        root.insert(
            "ai_cliche_count".into(),
            JsonValue::Number(self.ai_cliche_count as f64),
        );
        root.insert(
            "weasel_word_count".into(),
            JsonValue::Number(self.weasel_word_count as f64),
        );
        root.insert(
            "sentence_wall_count".into(),
            JsonValue::Number(self.sentence_wall_count as f64),
        );
        root.insert(
            "repeated_word_count".into(),
            JsonValue::Number(self.repeated_word_count as f64),
        );
        root.insert(
            "dialect_mismatch_count".into(),
            JsonValue::Number(self.dialect_mismatch_count as f64),
        );

        let spelling_arr = self
            .spelling_findings
            .iter()
            .map(|f| {
                let mut m = BTreeMap::new();
                m.insert("word".into(), JsonValue::String(f.word.clone()));
                m.insert("line".into(), JsonValue::Number(f.line as f64));
                m.insert(
                    "suggestions".into(),
                    JsonValue::Array(
                        f.suggestions
                            .iter()
                            .map(|s| {
                                let mut sm = BTreeMap::new();
                                sm.insert(
                                    "candidate".into(),
                                    JsonValue::String(s.candidate.clone()),
                                );
                                sm.insert(
                                    "edit_distance".into(),
                                    JsonValue::Number(s.edit_distance as f64),
                                );
                                JsonValue::Object(sm)
                            })
                            .collect(),
                    ),
                );
                JsonValue::Object(m)
            })
            .collect();
        root.insert("spelling_findings".into(), JsonValue::Array(spelling_arr));

        let prose_arr = self
            .prose_findings
            .iter()
            .map(|p| {
                let mut m = BTreeMap::new();
                m.insert("category".into(), JsonValue::String(p.category.clone()));
                m.insert(
                    "severity".into(),
                    JsonValue::String(p.severity.as_str().into()),
                );
                m.insert("line".into(), JsonValue::Number(p.line as f64));
                m.insert("excerpt".into(), JsonValue::String(p.excerpt.clone()));
                m.insert("message".into(), JsonValue::String(p.message.clone()));
                if let Some(ref s) = p.suggestion {
                    m.insert("suggestion".into(), JsonValue::String(s.clone()));
                }
                JsonValue::Object(m)
            })
            .collect();
        root.insert("prose_findings".into(), JsonValue::Array(prose_arr));
        JsonValue::Object(root)
    }

    /// Formats a compact Markdown summary suitable for editorial review panels.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "## LexiGuard Academic Prose & Spelling Audit ({})\n\n\
             - **Words**: {} | **Sentences**: {} | **Avg Sentence Length**: {:.1} words\n\
             - **Flesch Reading Ease**: {:.1} | **Flesch-Kincaid Grade**: {:.1} | **Gunning Fog**: {:.1}\n\
             - **Spelling Flags**: {} | **UK/US Mismatches**: {} | **Repeated Words**: {}\n\
             - **Passive Clauses**: {} (Chains: {}) | **Sentence Walls**: {}\n\
             - **Zombie Nouns**: {} | **AI Clichés**: {} | **Weasel Words**: {}\n",
            self.mode.as_str(),
            self.word_count,
            self.sentence_count,
            self.avg_sentence_words,
            self.flesch_reading_ease,
            self.flesch_kincaid_grade,
            self.gunning_fog_index,
            self.spelling_findings.len(),
            self.dialect_mismatch_count,
            self.repeated_word_count,
            self.passive_count,
            self.passive_chain_count,
            self.sentence_wall_count,
            self.zombie_noun_count,
            self.ai_cliche_count,
            self.weasel_word_count,
        );
        if !self.spelling_findings.is_empty() {
            out.push_str("\n### Spelling Suggestions\n");
            for f in &self.spelling_findings {
                let suggs: Vec<String> = f
                    .suggestions
                    .iter()
                    .map(|s| format!("`{}` (d={})", s.candidate, s.edit_distance))
                    .collect();
                out.push_str(&format!(
                    "- Line {}: `{}` -> {}\n",
                    f.line,
                    f.word,
                    if suggs.is_empty() {
                        "no suggestion within distance 2".to_string()
                    } else {
                        suggs.join(", ")
                    }
                ));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 1. Damerau-Levenshtein (Optimal String Alignment) Distance
// ---------------------------------------------------------------------------

/// Computes the Damerau-Levenshtein (Optimal String Alignment) distance between `a` and `b`,
/// counting insertions, deletions, substitutions, and adjacent transpositions as cost 1.
#[must_use]
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let n = av.len();
    let m = bv.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(m + 1) {
        *cell = j;
    }

    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(av[i - 1] != bv[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            // Adjacent transposition recurrence (Optimal String Alignment): swapping two
            // neighbouring characters (e.g. `hte` -> `the`) costs 1 edit rather than 2.
            if i > 1 && j > 1 && av[i - 1] == bv[j - 2] && av[i - 2] == bv[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[n][m]
}

// ---------------------------------------------------------------------------
// 2. Curated Embedded Dictionary & UK/US Lexicon
// ---------------------------------------------------------------------------

/// Curated UK <-> US spelling pairs (index 0 = UK, index 1 = US).
pub const UK_US_SPELLING_PAIRS: &[(&str, &str)] = &[
    ("analyse", "analyze"),
    ("analysed", "analyzed"),
    ("analysing", "analyzing"),
    ("optimise", "optimize"),
    ("optimised", "optimized"),
    ("optimising", "optimizing"),
    ("optimisation", "optimization"),
    ("prioritise", "prioritize"),
    ("prioritised", "prioritized"),
    ("prioritising", "prioritizing"),
    ("prioritisation", "prioritization"),
    ("characterise", "characterize"),
    ("characterised", "characterized"),
    ("characterising", "characterizing"),
    ("characterisation", "characterization"),
    ("standardise", "standardize"),
    ("standardised", "standardized"),
    ("standardisation", "standardization"),
    ("normalise", "normalize"),
    ("normalised", "normalized"),
    ("normalisation", "normalization"),
    ("visualise", "visualize"),
    ("visualised", "visualized"),
    ("visualising", "visualizing"),
    ("visualisation", "visualization"),
    ("summarise", "summarize"),
    ("summarised", "summarized"),
    ("summarising", "summarizing"),
    ("customise", "customize"),
    ("customised", "customized"),
    ("customising", "customizing"),
    ("customisation", "customization"),
    ("humanise", "humanize"),
    ("humanised", "humanized"),
    ("humanising", "humanizing"),
    ("humaniser", "humanizer"),
    ("generalise", "generalize"),
    ("generalised", "generalized"),
    ("generalisability", "generalizability"),
    ("utilised", "utilized"),
    ("utilisation", "utilization"),
    ("minimise", "minimize"),
    ("minimised", "minimized"),
    ("maximise", "maximize"),
    ("maximised", "maximized"),
    ("synthesise", "synthesize"),
    ("synthesised", "synthesized"),
    ("categorise", "categorize"),
    ("categorised", "categorized"),
    ("recognise", "recognize"),
    ("recognised", "recognized"),
    ("organise", "organize"),
    ("organised", "organized"),
    ("organising", "organizing"),
    ("organisation", "organization"),
    ("containerised", "containerized"),
    ("anonymised", "anonymized"),
    ("pseudonymised", "pseudonymized"),
    ("localised", "localized"),
    ("hybridise", "hybridize"),
    ("colour", "color"),
    ("colours", "colors"),
    ("behaviour", "behavior"),
    ("behaviours", "behaviors"),
    ("favour", "favor"),
    ("favoured", "favored"),
    ("honour", "honor"),
    ("labour", "labor"),
    ("tumour", "tumor"),
    ("tumours", "tumors"),
    ("rigour", "rigor"),
    ("rigorous", "rigorous"),
    ("modelling", "modeling"),
    ("modelled", "modeled"),
    ("labelled", "labeled"),
    ("labelling", "labeling"),
    ("centre", "center"),
    ("centres", "centers"),
    ("metre", "meter"),
    ("metres", "meters"),
    ("litre", "liter"),
    ("litres", "liters"),
    ("fibre", "fiber"),
    ("fibres", "fibers"),
    ("programme", "program"),
    ("acknowledgement", "acknowledgment"),
    ("catalogue", "catalog"),
    ("dialogues", "dialogs"),
    ("artefact", "artifact"),
    ("artefacts", "artifacts"),
    ("paediatric", "pediatric"),
    ("haematology", "hematology"),
    ("aetiology", "etiology"),
    ("anaemia", "anemia"),
    ("leukaemia", "leukemia"),
    ("foetal", "fetal"),
    ("oedema", "edema"),
    ("grey", "gray"),
    ("defence", "defense"),
    ("offence", "offense"),
    ("fulfil", "fulfill"),
    ("enrolment", "enrollment"),
    ("travelling", "traveling"),
    ("cancelling", "canceling"),
];

/// Common English + Academic + Scientific + Clinical + Bioinformatics core dictionary.
const CORE_ENGLISH_AND_ACADEMIC_WORDS: &str = "\
a able about above absence absent absolute academic accept acceptable acceptance accepted access accessible account \
accuracy accurate achieve achieved achievement across act action active actual actually adapt adapted adaptive add \
added addition additional address addressed adequate adjust adjusted adjustment administration adopt adopted advance \
advanced advantage affect affected after again against age agency aggregate aggregated agree agreement aid aim aimed \
air algorithm algorithmic algorithms align aligned alignment all allele alleles allelic allocate allocated allow \
allowed allowing almost alone along already also alter alteration altered alternative although always among amount \
amplitude analysis analyst analytical anchor ancient and angle annotate annotated annotation annual anomaly another \
answer any apart appear appearance appendix application applied apply approach appropriate approximate approximation \
architecture archive area argue argument arise around arrange array arrival article artificial as aside ask aspect \
assay assays assemble assembled assembly assess assessed assessment assign assigned assignment assist associated \
association assume assumed assumption assure asymmetric at atlas atom atomic attach attached attempt attend attention \
attribute attrition audit audited author authors automatic automation autonomy available average avoid aware away axis \
back background balance balanced band bar base baseline basic basis batch bayes bayesian be bear became because become \
bed before began begin beginning behalf behind being belief believe below bench benchmark benchmarked benchmarks \
beneficial benefit best beta better between beyond bias biased bibliography binary bind binding biological biology \
biomedical bioinformatics biostatistics bit black block blood blue board body bold bond bone book boolean bootstrap \
border both bottom bound boundary bounded box branch break breakpoint breakpoints brief bring broad broader budget \
build building built bulk burden by byte bytes \
cache calculate calculated calculation calibrate calibrated calibration call called caller callers calling calls came \
can cancer candidate candidates cannot cap capability capable capacity capital capture captured card care careful case \
cases cast catalog category causal cause cell cells cellular central centroid century certain chain challenge chance \
change changed channel chapter character characteristic charge chart check checked checklist chemical chemistry child \
children choice choose chosen chromosome chromosomal chromosomes chronic circle circuit citation citations cite cited \
claim claims class classic classification classified classifier classify clean clear clearance clearly clinical clinician clip \
clone close closed closely cluster clustered clustering clusters code codebase coefficient cohorts cohort cold \
collaborate collaboration collapse collapsed collect collected collection column columns combination combine combined \
combiner come command comment commercial commit common communicate community compact comparable compare compared \
comparison compatible compile compiled complete completed completely complex complexity compliance component components \
compose composite compound comprehensive compress compressed compute computed computer computing concatenate concept \
concern conclude concluded conclusion concordance concordant concrete concurrent condition conditional conduct conducted \
confidence confident config configuration confirm confirmation confirmed conflict confound confounded confounding \
connect connected consensus consequence conservation conservative consider considerable consideration consistent \
consistently console constant constrain constrained constraint construct constructed consume contact contain container \
containers containing content context contingency continue continuous contrast control controlled controls converge \
convergence conversion convert converted copy core correct corrected correction correlate correlated correlation cost \
costs could count counter counts couple course cover coverage covered create created creation credit criteria criterion \
critical cross cross-validation crucial csv cumulative curation current currently curve custom cut cutoff cycle \
daily data database databases dataset datasets date day days dead deal death debug decade decay decide decision declare \
declared decline decode decompose decrease default defect defence defend define defined definition degenerate degree \
delay delete deleted deletion deletions deliver delivery delta demand demonstrate demonstrated dense density deny \
department depend dependent deploy deployed deployment depth derive derived describe described description descriptive \
design designed desktop despite detail detailed detect detected detection detector determine determined develop \
developed developer development device diagnostic diagnostics diagram dialect difference different differential difficult \
digit digital dimension dimensional direct directed direction directly directory disable discrete discriminate \
discrimination discuss discussed discussion disease disk disorder disorders display distance distinct distinguish \
distribute distributed distribution diverge diverse diversity divide divided division dna do document documentation \
documented does doi domain done dose double down downstream draft draw drawn drift drive driven drop drug dual due \
duplicate duplicated duplication duplications duration during dynamic \
each earlier early earth ease easily east easy echo edge edit edited edition editor editorial effect effective \
effectively efficiency efficient effort eight either element elementary elevate eligible eliminate elimination else \
email embed embedded emerge empirical employ empty enable enabled encode encoded encounter end endpoint enforce \
enforced engine engineer engineering english enhance enhanced enough ensemble ensure enter entire entity entry \
environment environmental enzyme epidemic epigenetic equal equally equation equations equipment equity equivalent \
error errors escape especially essential establish established estimate estimated estimation etl evaluate evaluated \
evaluation even event events eventually ever every evidence evident exact exactly examine examined examiner example \
exceed excel excellent except exception excess exchange exclude excluded exclusion execute executed execution executive \
exemplar exercise exist existence existing exon exonic exons exome exomes expand expect expected expense experience \
experiment experimental expert explain explained explanation explicit explicitly explore export exported expose express \
expressed expression extend extended extension external extra extract extracted extraction extreme \
face facility fact factor factors fail failed failure fair fairly fall false family far fast faster fatal feature \
features federal feed feedback feel fell female few fewer fiber fibre fiction field fields fifteen fifty figure figures \
file files fill filter filtered filtering final finally finance financial find finding findings fine finish finite \
first fisher fit five fix fixed flag flagged flat float flow focus focused fold folding follow followed following font \
for force forced forecast foreign forest forever form formal format formatted formula formulas formulate found \
foundation four fraction fragment frame framework free freedom frequency frequent frequently fresh from front full \
fully function functional fund fundamental funding funnel further future \
gain gap gate gather gave gene general generally generate generated generation generic genes genetic genetics genome \
genomes genomic genomics genotype genotypes genuine geometric geometry get give given global glossary go goal gold \
good governance grade gradient grammar grand grant grants graph graphic graphics great greater greatest green grid \
ground grounded group grouped grouping groups grow growth guarantee guard guide guideline guidelines \
had half hand handle handled happen haplotype haplotypes hard hardware harmonic has have he head header heading health \
healthy hear heart heat heavy height held help helpful hence her here heterogeneity heterogeneous heuristic hidden \
hierarchical hierarchy high higher highest highlight highly histogram history hit hold home homogeneous honest hope \
horizontal hospital host hostile hour hours house how however html http hub human hybrid hypothesis \
i idea ideal identical identification identify identity if ignore illegal image immediate impact implement implemented \
implementation implicit imply import important impose impossible improve improved improvement in inaccurate include \
included including inclusion income incomplete increase increased increasing indeed independent index indexed indicate \
indicated indicator indirect individual induce industry infer inference infinite influence info inform information \
infrastructure ingest inherit inheritance initial initially initiate inject injection inline input insert inserted \
insertion insertions inside insight inspect inspection install installed instance instant instead institute institution \
institutional instruct instruction instrument integer integrate integrated integration integrity intellect intelligence \
intend intense intent interact interaction interactive intercept interest interface interim internal international \
internet interpret interpretation interval intervals intervention into introduce introduced introduction invalid \
invariant inverse invert inverted investigate investigated investigation invoice involve involved iron irregular is \
isolate isolated isolation issue issued it item items iterate iteration its itself \
join joined joint journal journals judge judgment jump june just justify \
kaplan keep kept key keyboard keys keyword kind kit know knowledge known kruskal \
lab label labels laboratory lack lag lan land landscape language large largely larger largest last late later latest \
latex lattice launch law layer layout lead leader leading leaf leak leakage learn learned learning least leave led \
ledger left legacy legal legend length less lesson let letter level leverage library licence license life lift light \
like likely limit limitation limitations limited line linear lines link linked list listen literal literature little \
live load local locally locate location lock locked log logarithm logic logical logistic long longer longitudinal look \
loop loopback loose lose loss lost lot low lower lowest \
machine macro made magic magnitude main maintain maintained major majority make maker male manage managed management \
manager mandate mandatory manifest manipulate manual manuscript manuscripts many map mapped mapping margin mark marked \
marker markers markdown market mask mass match matched material mathematical mathematics matrix matter max maximum may \
maybe mean meaning means meant measure measured measurement measures mechanism median medical medicine medium meet \
member memory mental mention merge merged merging merit meta metadata method methodological methodology methods \
metric metrics micro middle might migrate mild million min mind minimal minimum minor minority minus minute mirror \
miss missed missing mission mistake mix mixed mixture mode model models moderate modern modify modular module modules \
moment monitor monitoring monochrome monotone monotonic month monthly months more moreover morning most mostly mother \
motion mount move moved movement much multi multiple multiply must mutate mutation mutations mutual my \
name named narrow nation national native natural nature near nearly necessary need needed negative neighbour neither \
nested net network neutral never new next night nine no node nodes noise nominal none nonlinear nonparametric nor norm \
normal normally north not note notebook notes nothing notice novel now nuclear nucleotide null number numbers numeric \
numerical numerous \
object objective objectives observe observed observer obtain obtained obvious occasion occur occurred occurrence odd \
odds of off offer office official offline often old omit on once one online only open operate operating operation \
operational operator opinion opportunity oppose opposite optimal option optional or order ordered ordinary organ \
organic origin original orphan orthogonal other otherwise our out outcome outer outline output outside over overall \
overfit overhead overlap overlay override overview own owner \
pack package pad page pages paid pair paired pairs palette panel panels paper papers paradigm parallel parameter \
parameters parametric parent parental parity parse parsed parser part partial participate particle particular \
particularly partition partner pass passage passed passive past patch path pathogenic pathology paths pathway patient \
patients pattern patterns pause pay peak pearson peer penalty pending people per percent percentage percentile perform \
performance performed perhaps period periodic permanent permit persist person personal personnel perspective phase \
phenotype phenotypes philosophy phone phrase physical physician pick picture piece pillar pilot pin pipeline pipelines \
pivot pixel place placed plain plan plane plant platform plausible play please plot plotted plots plus point pointed \
points policy polish pool pooled poor popia popular population populations port portable portion portrait position \
positive possible post poster potential power practical practice precise precision predict predicted prediction \
predictor prefer preference prefix preflight preliminary prepare present presentation preserve preset press pressure \
pretty prevent previous previously price primary prime principal principle print prior priority privacy private \
probability probable probe probes problem procedure proceed process processed processing produce produced product \
production profile profit program project projects promise promote prompt proof proper properly property proportion \
proportional propose proposed prose prospective protect protection protein protocol prove proven provide provided \
provider provenance proxy prune public publication publish published pull pure purpose push put pyramid \
quadratic qualify qualitative quality quantify quantitative quantity quarter query question queue quick quickly quiet \
quite quota quote \
race radial radiation radical radius raise ram random range rank ranked rapid rapidly rare rate rates rather ratio \
rationale raw reach react reactive read readable readability reader ready real realistic reality really reason \
reasonable recall receive received recent recently recipe reciprocal record recorded records recover recovery red \
reduce reduced reduction redundant ref reference references refine refined reflect region regional regions register \
registry regress regression regular regularize reject rejected relate related relation relationship relative relatively \
release relevant reliable relief rely remain remainder remaining remark remember remote remove removed rename render \
rendered repair repeat repeated replace replaced replicate report reported repository represent representation \
reproduce reproducibility reproducible request require required requirement research researcher reserve residual \
resilience resolution resolve resolved resource resources respect response responsible rest restore restrict restricted \
result results resume retain return reveal revenue reverse review reviewer revise revised revision rich rid right \
ring rise risk robust role roll root rotate rotation rough round route routine row rows rule rules run running runtime \
safe safety sage said same sample samples sampling sandbox save saved saw say scale scaled scaling scan scanner \
scatter scenario scene schedule schema scheme school science scientific scientist scope score scored scores screen \
screening script scripts search second secondary secret section sections sector secure security see seed seek seem \
seen segment segmentation select selected selection self sell semantic semi send senior sense sensitive sensitivity \
sentence sentences separate separated sequence sequencing sequential serial series serious serve server service session \
set sets setting settle seven several severe severity sha shadow shall shape share shared sharp she sheet shell shift \
short shorter should show showed shown shrink side sign signal signature significance significant silence silent \
similar similarity simple simplify simulate simulated simulation simultaneous since single singleton site sites six \
size skew skewness skill skills skip slice slight slightly slope slow small smaller smart smooth snap snapshot so \
social society software solid solution solve solved some somehow someone something sometimes somewhat somewhere son \
soon sort sorted sound source south space span sparse speak special species specific specifically specification \
specificity specimen spectrum speech speed spell spelling spend spent sphere split spoke spread spreadsheet spring \
square stability stable stack stage stages stand standalone standard star start state stated statement static station \
statistic statistical statistics status stay steady stem step steps still stochastic stock stop storage store stored \
story straight strain strand strategy stratification stratified stratify stream strength stress strict strictly strike \
string strip strong stronger structure structured student studies study style sub subject submit submitted subset \
substance substantial subtle subtract succeed success successful such sudden suffer sufficient suffix suggest \
suggested suggestion suit suitable suite sum summary summer super supervise supervisor supplement supply support \
supported suppose sure surface surgery surname surrogate survey survival survive suspect sustain svg swap sweep switch \
symbol symbolic symbols symmetric symmetry symptom syndrome syntax synthesis synthetic system systematic systems \
tab table tables tabular tag tail take taken talk tall target targeted targets task tasks tax taxonomy team technical \
technique technology tell temp template templates temporary ten tend tendency term terminal terms test tested testing \
text texture than thank that the their them theme themselves then theory there therefore thermal these they thick thin \
thing things think third this thorough those though thought thousand thread three threshold through throughout throw \
thus tick tie tier tiers tight time timeline timeout timestamp tiny title to today together token tokens tolerance \
tone too took tool tools top topic topology total touch toward towards trace track tracked tracker trade tradition \
traditional traffic train trained training trajectory transcript transcriptome transfer transform transformation \
transition translate translation translucent transmit transparent transpose trap travel treat treated treatment tree \
trend trial trials triangle trim trio triple true truncate trust truth try tsv tube tune tuple turn twelve twenty \
twice two type typed types typical typically typography \
ultimate unable unaffected unaware uncertain uncertainty under undergo underlying underscore understand understood \
undertake uniform unified union unique unit units universal university unix unknown unless unlike unlikely unlimited \
unmatched unpack unprivileged unsafe unsigned unstable until unusual up update updated upgrade upon upper upright \
upstream upward uri url us usage use used useful user users using usual usually utf utility \
valid validate validated validation validity value values variable variables variance variant variants variation \
variety various vary vector vendor venn verb verbose verify verified version versions vertical very via viable view \
viewer virtual virus visible vision visit visual vital viva vocabulary voice volume vote \
wait walk wall want war warm warn warning warrant was wash waste watch water wave way we weak weakness wealth wear \
web week weekly weight weighted weird welcome well went were west wet what whatever wheel when whenever where \
whereas whereby whether which while white who whole whom whose why wide widely width wilcoxon wild will wilson win \
window winner winter wire wise wish with within without witness woman won wonder wood word words work worked worker \
workflow workflows working workspace world worry worse worst worth would write writer writing written wrong wrote \
xml xor year yearly years yellow yes yesterday yet yield you young your zero zip zone \
";

/// Zombie-noun nominalisations paired with crisp active-verb replacements.
const ZOMBIE_NOUNS: &[(&str, &str)] = &[
    ("utilisation", "use"),
    ("utilization", "use"),
    ("implementation", "implement"),
    ("facilitation", "enable"),
    ("investigation", "investigate"),
    ("demonstration", "show"),
    ("determination", "determine"),
    ("examination", "examine"),
    ("consideration", "consider"),
    ("recommendation", "recommend"),
    ("operationalisation", "apply"),
    ("operationalization", "apply"),
    ("contextualisation", "frame"),
    ("contextualization", "frame"),
    ("conceptualisation", "design"),
    ("conceptualization", "design"),
    ("prioritisation", "prioritise"),
    ("prioritization", "prioritize"),
    ("characterisation", "characterise"),
    ("characterization", "characterize"),
    ("quantification", "quantify"),
    ("identification", "identify"),
    ("verification", "verify"),
    ("optimisation", "optimise"),
    ("optimization", "optimize"),
];

/// Stock AI clichés, puffery phrases, and inflated transitions.
const AI_CLICHES: &[(&str, &str)] = &[
    ("delve into", "replace with 'examine' or 'analyse'"),
    ("delves into", "replace with 'examines' or 'analyses'"),
    ("delving into", "replace with 'examining' or 'analysing'"),
    ("rich tapestry", "remove inflated metaphor"),
    ("tapestry of", "remove inflated metaphor"),
    (
        "testament to",
        "state the direct empirical evidence instead",
    ),
    ("pivotal role", "specify the exact measurable effect"),
    (
        "of paramount importance",
        "replace with 'essential' or state the risk directly",
    ),
    (
        "groundbreaking",
        "replace with specific quantitative advance",
    ),
    ("game-changer", "replace with concrete performance gain"),
    ("game-changing", "replace with concrete performance gain"),
    ("seamlessly", "describe the concrete interface or handoff"),
    (
        "paradigm shift",
        "avoid hype; state the measurable methodological difference",
    ),
    ("cutting-edge", "cite exact version or benchmark instead"),
    (
        "state-of-the-art",
        "name the exact baseline comparator instead",
    ),
    ("unprecedented", "verify historical claim or remove hype"),
    ("ever-evolving", "remove filler adjective"),
    ("it is worth noting that", "cut throat-clearing opener"),
    ("it is important to note that", "cut throat-clearing opener"),
    (
        "in conclusion, it is clear that",
        "state the conclusion directly",
    ),
    ("unlock new insights", "state the exact finding"),
    ("comprehensive landscape", "replace with specific scope"),
    ("multifaceted", "list the concrete dimensions instead"),
    ("meticulously", "describe the exact protocol step instead"),
    ("spearhead", "replace with 'lead'"),
    (
        "holistic approach",
        "specify the exact integrated components",
    ),
    ("foster collaboration", "state the concrete workflow"),
    ("in the realm of", "replace with 'in'"),
];

/// Single-word AI puffery triggers (checked on whole words).
const AI_CLICHE_WORDS: &[(&str, &str)] = &[
    ("delve", "replace with 'examine' or 'analyse'"),
    ("delves", "replace with 'examines' or 'analyses'"),
    ("delving", "replace with 'examining' or 'analysing'"),
    ("tapestry", "remove stock AI metaphor"),
    ("groundbreaking", "replace with exact quantitative gain"),
    ("seamlessly", "replace with concrete integration detail"),
    ("unprecedented", "replace with verifiable comparison"),
    ("paramount", "replace with concrete priority"),
    ("multifaceted", "name the specific factors"),
    ("beacon", "remove inflated metaphor"),
];

/// Weasel words that weaken empirical precision when unqualified.
const WEASEL_WORDS: &[&str] = &[
    "very",
    "quite",
    "rather",
    "somewhat",
    "arguably",
    "virtually",
    "substantially",
    "largely",
    "mostly",
    "generally",
    "many",
    "several",
    "various",
    "numerous",
    "clearly",
    "obviously",
    "undoubtedly",
    "apparently",
    "presumably",
    "seemingly",
    "fairly",
    "extremely",
    "remarkably",
];

const BE_AUXILIARIES: &[&str] = &["is", "are", "was", "were", "be", "been", "being"];

const IRREGULAR_PARTICIPLES: &[&str] = &[
    "built",
    "chosen",
    "done",
    "drawn",
    "driven",
    "found",
    "given",
    "grown",
    "held",
    "known",
    "led",
    "made",
    "paid",
    "proven",
    "put",
    "read",
    "run",
    "seen",
    "sent",
    "set",
    "shown",
    "split",
    "taken",
    "told",
    "understood",
    "written",
];

/// Pure-Rust **LexiGuard** spellchecker & academic prose engine.
#[derive(Clone, Debug)]
pub struct StyleGuardEngine {
    config: StyleGuardConfig,
    dictionary: HashSet<String>,
    sorted_vocab: Vec<String>,
    uk_to_us: HashMap<String, String>,
    us_to_uk: HashMap<String, String>,
}

impl StyleGuardEngine {
    /// Builds a new **LexiGuard** engine with the embedded English + scientific lexicon
    /// plus any custom words in `config.custom_dictionary`.
    #[must_use]
    pub fn new(config: StyleGuardConfig) -> Self {
        let mut dictionary = HashSet::with_capacity(2048);
        for w in CORE_ENGLISH_AND_ACADEMIC_WORDS.split_whitespace() {
            let clean = w.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                dictionary.insert(clean);
            }
        }
        let mut uk_to_us = HashMap::new();
        let mut us_to_uk = HashMap::new();
        for &(uk, us) in UK_US_SPELLING_PAIRS {
            if uk != us {
                uk_to_us.insert(uk.to_string(), us.to_string());
                us_to_uk.insert(us.to_string(), uk.to_string());
            }
            if config.mode.is_commonwealth() {
                dictionary.insert(uk.to_string());
            } else {
                dictionary.insert(us.to_string());
            }
        }
        // Variant-specific accepted regional vocabulary (keeps valid regional terms out of spelling false positives)
        let regional_vocab: &[&str] = match config.mode {
            SpellingMode::Uk => &[
                "nhs",
                "ukri",
                "nihr",
                "gbp",
                "postcode",
                "postcodes",
                "gcse",
                "bursary",
                "bursaries",
                "pavement",
                "tap",
            ],
            SpellingMode::Us => &[
                "nih", "fda", "hipaa", "usd", "zipcode", "sidewalk", "faucet", "program",
            ],
            SpellingMode::In => &[
                "lakh",
                "lakhs",
                "crore",
                "crores",
                "rupee",
                "rupees",
                "inr",
                "icmr",
                "aiims",
                "dbt",
                "csir",
                "ugc",
                "naac",
                "nirf",
                "ayurveda",
                "ayurvedic",
                "panchayat",
                "tehsil",
                "taluk",
                "aadhaar",
                "bharat",
                "prepone",
                "preponed",
                "felicitate",
                "felicitation",
                "footpath",
                "tap",
            ],
            SpellingMode::Au => &[
                "nhmrc",
                "csiro",
                "aud",
                "medicare",
                "outback",
                "bushfire",
                "bushfires",
                "electorate",
                "postcode",
                "postcodes",
                "program",
                "footpath",
                "tap",
            ],
            SpellingMode::Za => &[
                "popia",
                "hrec",
                "samrc",
                "nrf",
                "wits",
                "zar",
                "rand",
                "rands",
                "matric",
                "bursary",
                "bursaries",
                "veld",
                "karoo",
                "fynbos",
                "ubuntu",
                "indaba",
                "municipality",
                "provincial",
                "township",
                "townships",
                "cellphone",
                "pavement",
                "tap",
            ],
        };
        for &word in regional_vocab {
            dictionary.insert(word.to_string());
        }
        for w in &config.custom_dictionary {
            let clean = w.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                dictionary.insert(clean);
            }
        }
        let mut sorted_vocab: Vec<String> = dictionary.iter().cloned().collect();
        sorted_vocab.sort();

        Self {
            config,
            dictionary,
            sorted_vocab,
            uk_to_us,
            us_to_uk,
        }
    }

    /// Adds a custom word to the active in-memory dictionary.
    pub fn add_custom_word(&mut self, word: &str) {
        let clean = word.trim().to_ascii_lowercase();
        if !clean.is_empty() && self.dictionary.insert(clean.clone()) {
            self.sorted_vocab.push(clean);
            self.sorted_vocab.sort();
        }
    }

    /// Returns `true` if `word` is accepted under the active dictionary and morphology rules.
    #[must_use]
    pub fn is_known_word(&self, raw_word: &str) -> bool {
        let trimmed = raw_word.trim_matches(|c: char| !c.is_alphabetic());
        if trimmed.len() <= 1 {
            return true;
        }
        // Skip ALL-CAPS acronyms (e.g., CNV, DNA, RNA, VCF, SQL, HTML, ACMG).
        if trimmed.len() >= 2 && trimmed.chars().all(|c| c.is_ascii_uppercase()) {
            return true;
        }
        // Handle hyphenated compounds recursively if every part is valid.
        if trimmed.contains('-') {
            let parts: Vec<&str> = trimmed.split('-').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 2 && parts.iter().all(|p| self.is_known_word(p)) {
                return true;
            }
        }

        let lower = trimmed.to_ascii_lowercase();
        // Dialect mismatches are flagged explicitly by the dialect auditor, not as gibberish.
        if self.uk_to_us.contains_key(&lower) || self.us_to_uk.contains_key(&lower) {
            return true;
        }
        if self.dictionary.contains(&lower) {
            return true;
        }
        // Handle regular English morphological inflections cleanly.
        self.matches_known_inflection(&lower)
    }

    fn matches_known_inflection(&self, lower: &str) -> bool {
        let strip_candidates: &[(&str, &str)] = &[
            ("ies", "y"),
            ("ied", "y"),
            ("ier", "y"),
            ("iest", "y"),
            ("ves", "f"),
            ("ves", "fe"),
            ("ing", ""),
            ("ing", "e"),
            ("ed", ""),
            ("ed", "e"),
            ("es", ""),
            ("s", ""),
            ("er", ""),
            ("er", "e"),
            ("est", ""),
            ("est", "e"),
            ("ly", ""),
            ("ness", ""),
            ("ment", ""),
            ("ally", "al"),
        ];
        for &(suffix, replacement) in strip_candidates {
            if let Some(stem) = lower.strip_suffix(suffix) {
                if stem.len() >= 2 {
                    let cand = format!("{stem}{replacement}");
                    if self.dictionary.contains(&cand) {
                        return true;
                    }
                    // Doubled final consonant before -ed / -ing / -er (e.g. "mapped" -> "map").
                    if matches!(suffix, "ed" | "ing" | "er" | "est") && stem.len() >= 3 {
                        let bytes = stem.as_bytes();
                        if bytes[bytes.len() - 1] == bytes[bytes.len() - 2] {
                            let dedup = &stem[..stem.len() - 1];
                            if self.dictionary.contains(dedup) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        // Common academic prefixes (non-, sub-, pre-, post-, multi-, inter-, intra-, co-, re-, un-, de-).
        for prefix in [
            "non", "sub", "pre", "post", "multi", "inter", "intra", "over", "under", "re", "un",
            "de", "bi", "tri", "micro", "macro", "bio", "pseudo", "meta",
        ] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                if rest.len() >= 3 && self.dictionary.contains(rest) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns deterministically ranked spelling suggestions within Damerau-Levenshtein
    /// edit distance `<= 2`.
    #[must_use]
    pub fn suggest(&self, word: &str, max_results: usize) -> Vec<SpellingSuggestion> {
        let lower = word.trim().to_ascii_lowercase();
        if lower.is_empty() || max_results == 0 {
            return Vec::new();
        }
        let target_len = lower.chars().count();
        let first_char = lower.chars().next();

        let mut scored: Vec<(usize, usize, usize, String)> = Vec::new();
        // Triangle-inequality length filter skips vocabulary entries differing by > 2 chars
        // before running DP; sort ties by edit distance, matching initial char, length delta, lex.
        for cand in &self.sorted_vocab {
            let cand_len = cand.chars().count();
            if cand_len.abs_diff(target_len) > 2 {
                continue;
            }
            let dist = damerau_levenshtein(&lower, cand);
            if (1..=2).contains(&dist) {
                let first_penalty = usize::from(cand.chars().next() != first_char);
                let len_diff = cand_len.abs_diff(target_len);
                scored.push((dist, first_penalty, len_diff, cand.clone()));
            }
        }
        scored.sort();
        scored
            .into_iter()
            .take(max_results)
            .map(|(dist, _, _, cand)| SpellingSuggestion {
                candidate: cand,
                edit_distance: dist,
            })
            .collect()
    }

    /// Runs a full **LexiGuard** spellcheck, prose-quality, and readability audit on `text`.
    #[must_use]
    pub fn audit(&self, text: &str) -> StyleGuardReport {
        let clean_text = strip_latex_and_code_markup(text);
        let mut spelling_findings = Vec::new();
        let mut prose_findings = Vec::new();

        let mut word_count = 0usize;
        let mut syllable_count = 0usize;
        let mut complex_word_count = 0usize;
        let mut zombie_noun_count = 0usize;
        let mut ai_cliche_count = 0usize;
        let mut weasel_word_count = 0usize;
        let mut repeated_word_count = 0usize;
        let mut dialect_mismatch_count = 0usize;

        let mut seen_uk_words: BTreeSet<String> = BTreeSet::new();
        let mut seen_us_words: BTreeSet<String> = BTreeSet::new();
        let mut prev_word: Option<String> = None;

        for (line_idx, raw_line) in clean_text.lines().enumerate() {
            let line_no = line_idx + 1;
            let lower_line = raw_line.to_ascii_lowercase();

            // Multi-word AI cliché phrase screening.
            for &(phrase, hint) in AI_CLICHES {
                if contains_phrase(&lower_line, phrase) {
                    ai_cliche_count += 1;
                    prose_findings.push(ProseFinding {
                        category: "ai_cliche".into(),
                        severity: ProseSeverity::Warning,
                        line: line_no,
                        excerpt: phrase.to_string(),
                        message: format!("Stock AI cliché / puffery phrase '{phrase}' detected."),
                        suggestion: Some(hint.to_string()),
                    });
                }
            }

            // Regional lexical phrase awareness per variant (en-GB, en-US, en-IN, en-AU, en-ZA).
            let regional_phrases: &[(&str, &str)] = match self.config.mode {
                SpellingMode::Uk => &[
                    ("zip code", "postcode"),
                    ("sidewalk", "pavement"),
                    ("faucet", "tap"),
                    ("cell phone", "mobile phone"),
                ],
                SpellingMode::Us => &[("postcode", "ZIP code"), ("pin code", "ZIP code")],
                SpellingMode::In => &[
                    ("zip code", "PIN code"),
                    ("sidewalk", "footpath"),
                    ("faucet", "tap"),
                    ("cell phone", "mobile phone"),
                ],
                SpellingMode::Au => &[
                    ("zip code", "postcode"),
                    ("sidewalk", "footpath"),
                    ("faucet", "tap"),
                    ("cell phone", "mobile phone"),
                ],
                SpellingMode::Za => &[
                    ("zip code", "postal code"),
                    ("sidewalk", "pavement"),
                    ("faucet", "tap"),
                ],
            };
            for &(avoid_phrase, prefer_phrase) in regional_phrases {
                if contains_phrase(&lower_line, avoid_phrase) {
                    prose_findings.push(ProseFinding {
                        category: "regional_lexicon".into(),
                        severity: ProseSeverity::Info,
                        line: line_no,
                        excerpt: avoid_phrase.to_string(),
                        message: format!(
                            "Regional lexical variant '{avoid_phrase}' detected under {} mode.",
                            self.config.mode.as_str()
                        ),
                        suggestion: Some(format!(
                            "Prefer '{prefer_phrase}' for {}.",
                            self.config.mode.as_str()
                        )),
                    });
                }
            }

            for token in extract_word_tokens(raw_line) {
                word_count += 1;
                let lower = token.to_ascii_lowercase();
                let syl = count_syllables(&lower);
                syllable_count += syl;
                if is_gunning_fog_complex(&token, &lower, syl) {
                    complex_word_count += 1;
                }

                // 1. Consecutive repeated word detection ("the the", "is is").
                if let Some(ref prev) = prev_word {
                    if prev == &lower
                        && lower.len() >= 2
                        && lower.chars().all(|c| c.is_alphabetic())
                    {
                        repeated_word_count += 1;
                        prose_findings.push(ProseFinding {
                            category: "repeated_word".into(),
                            severity: ProseSeverity::Error,
                            line: line_no,
                            excerpt: format!("{prev} {lower}"),
                            message: format!("Consecutive repeated word '{lower} {lower}'."),
                            suggestion: Some(format!("Remove duplicate '{lower}'.")),
                        });
                    }
                }
                prev_word = Some(lower.clone());

                // 2. Regional English dialect tracking & target-mode enforcement (en-GB/IN/AU/ZA vs en-US).
                if let Some(us_equiv) = self.uk_to_us.get(&lower) {
                    seen_uk_words.insert(lower.clone());
                    if self.config.mode == SpellingMode::Us {
                        dialect_mismatch_count += 1;
                        prose_findings.push(ProseFinding {
                            category: "spelling_dialect".into(),
                            severity: ProseSeverity::Warning,
                            line: line_no,
                            excerpt: token.clone(),
                            message: format!(
                                "Commonwealth spelling '{token}' found under {} mode (expected '{us_equiv}').",
                                self.config.mode.as_str()
                            ),
                            suggestion: Some(us_equiv.clone()),
                        });
                    }
                } else if let Some(uk_equiv) = self.us_to_uk.get(&lower) {
                    // Australian English (Macquarie) accepts "program" alongside "programme".
                    if self.config.mode == SpellingMode::Au && lower == "program" {
                        // Accepted Australian convention
                    } else {
                        seen_us_words.insert(lower.clone());
                        if self.config.mode.is_commonwealth() {
                            dialect_mismatch_count += 1;
                            prose_findings.push(ProseFinding {
                                category: "spelling_dialect".into(),
                                severity: ProseSeverity::Warning,
                                line: line_no,
                                excerpt: token.clone(),
                                message: format!(
                                    "US spelling '{token}' found under {} mode (expected '{uk_equiv}').",
                                    self.config.mode.as_str()
                                ),
                                suggestion: Some(uk_equiv.clone()),
                            });
                        }
                    }
                }

                // 3. Zombie-noun nominalisation detector.
                if let Some(&(_, verb)) = ZOMBIE_NOUNS.iter().find(|&&(n, _)| n == lower) {
                    zombie_noun_count += 1;
                    prose_findings.push(ProseFinding {
                        category: "zombie_noun".into(),
                        severity: ProseSeverity::Info,
                        line: line_no,
                        excerpt: token.clone(),
                        message: format!(
                            "Zombie-noun nominalisation '{token}' weakens prose vigour."
                        ),
                        suggestion: Some(format!("Consider active verb '{verb}'.")),
                    });
                }

                // 4. Single-word AI cliché detector.
                if let Some(&(_, hint)) = AI_CLICHE_WORDS.iter().find(|&&(w, _)| w == lower) {
                    ai_cliche_count += 1;
                    prose_findings.push(ProseFinding {
                        category: "ai_cliche".into(),
                        severity: ProseSeverity::Warning,
                        line: line_no,
                        excerpt: token.clone(),
                        message: format!("Inflated / stock AI word '{token}' detected."),
                        suggestion: Some(hint.to_string()),
                    });
                }

                // 5. Weasel word detector.
                if WEASEL_WORDS.binary_search(&lower.as_str()).is_ok()
                    || WEASEL_WORDS.contains(&lower.as_str())
                {
                    weasel_word_count += 1;
                    prose_findings.push(ProseFinding {
                        category: "weasel_word".into(),
                        severity: ProseSeverity::Info,
                        line: line_no,
                        excerpt: token.clone(),
                        message: format!(
                            "Imprecise weasel word '{token}'; replace with exact quantification."
                        ),
                        suggestion: None,
                    });
                }

                // 6. Pure-Rust dictionary spellcheck + edit-distance <= 2 ranked suggestions.
                // Skip capitalized mid-sentence proper nouns if not sentence-start? No: still
                // check known words, skip proper nouns only if they look like author surnames with initials.
                if !self.is_known_word(&token) {
                    let suggestions = self.suggest(&token, self.config.max_suggestions);
                    spelling_findings.push(SpellingFinding {
                        word: token.clone(),
                        line: line_no,
                        suggestions,
                    });
                }
            }
        }

        // Mixed-dialect document-level consistency warning.
        if !seen_uk_words.is_empty() && !seen_us_words.is_empty() {
            prose_findings.push(ProseFinding {
                category: "dialect_consistency".into(),
                severity: ProseSeverity::Warning,
                line: 1,
                excerpt: format!(
                    "UK: [{}] vs US: [{}]",
                    seen_uk_words
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                    seen_us_words
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                message: "Mixed UK and US spellings detected in the same document.".into(),
                suggestion: Some(format!(
                    "Standardise consistently to {}.",
                    self.config.mode.as_str()
                )),
            });
        }

        // Sentence-level analysis: sentence walls, passive clauses, and passive chains.
        let sentences = split_sentences_with_lines(&clean_text);
        let sentence_count = sentences.len().max(usize::from(word_count > 0));
        let mut passive_count = 0usize;
        let mut passive_chain_count = 0usize;
        let mut sentence_wall_count = 0usize;
        let mut consecutive_passive_sentences = 0usize;

        for (line_no, sentence) in &sentences {
            let words = extract_word_tokens(sentence);
            if words.len() > self.config.max_sentence_words {
                sentence_wall_count += 1;
                prose_findings.push(ProseFinding {
                    category: "sentence_wall".into(),
                    severity: ProseSeverity::Warning,
                    line: *line_no,
                    excerpt: truncate_excerpt(sentence, 90),
                    message: format!(
                        "Long sentence wall ({} words; threshold {}).",
                        words.len(),
                        self.config.max_sentence_words
                    ),
                    suggestion: Some("Split into two concise sentences.".into()),
                });
            }

            let clause_hits = count_passive_clauses(&words);
            if clause_hits > 0 {
                passive_count += clause_hits;
                consecutive_passive_sentences += 1;
                prose_findings.push(ProseFinding {
                    category: "passive_voice".into(),
                    severity: ProseSeverity::Info,
                    line: *line_no,
                    excerpt: truncate_excerpt(sentence, 90),
                    message: format!("Passive construction detected ({clause_hits} clause(s))."),
                    suggestion: Some(
                        "Prefer an active subject-verb construction where appropriate.".into(),
                    ),
                });
                // Escalate passive voice to a `passive_chain` warning when either multiple
                // passive clauses occur in one sentence or >= 2 consecutive sentences are passive.
                if clause_hits >= 2 || consecutive_passive_sentences >= 2 {
                    passive_chain_count += 1;
                    prose_findings.push(ProseFinding {
                        category: "passive_chain".into(),
                        severity: ProseSeverity::Warning,
                        line: *line_no,
                        excerpt: truncate_excerpt(sentence, 90),
                        message: "Passive-voice chain detected (multiple consecutive or compound passive clauses).".into(),
                        suggestion: Some("Break the passive chain by introducing an active agent.".into()),
                    });
                }
            } else {
                consecutive_passive_sentences = 0;
            }
        }

        let avg_sentence_words = if sentence_count > 0 {
            word_count as f64 / sentence_count as f64
        } else {
            0.0
        };
        let syllables_per_word = if word_count > 0 {
            syllable_count as f64 / word_count as f64
        } else {
            0.0
        };
        let complex_pct = if word_count > 0 {
            100.0 * complex_word_count as f64 / word_count as f64
        } else {
            0.0
        };

        let flesch_reading_ease = if word_count > 0 {
            206.835 - 1.015 * avg_sentence_words - 84.6 * syllables_per_word
        } else {
            0.0
        };
        let flesch_kincaid_grade = if word_count > 0 {
            (0.39 * avg_sentence_words + 11.8 * syllables_per_word - 15.59).max(0.0)
        } else {
            0.0
        };
        let gunning_fog_index = if word_count > 0 {
            0.4 * (avg_sentence_words + complex_pct)
        } else {
            0.0
        };

        StyleGuardReport {
            mode: self.config.mode,
            word_count,
            sentence_count,
            syllable_count,
            complex_word_count,
            avg_sentence_words,
            flesch_reading_ease,
            flesch_kincaid_grade,
            gunning_fog_index,
            spelling_findings,
            prose_findings,
            passive_count,
            passive_chain_count,
            zombie_noun_count,
            ai_cliche_count,
            weasel_word_count,
            sentence_wall_count,
            repeated_word_count,
            dialect_mismatch_count,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Text Cleaning, Readability & Clause Helpers
// ---------------------------------------------------------------------------

fn strip_latex_and_code_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_code_fence = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            out.push('\n');
            continue;
        }
        if in_code_fence {
            out.push('\n');
            continue;
        }
        let cleaned = strip_inline_latex_and_urls(line);
        out.push_str(&cleaned);
        out.push('\n');
    }
    out
}

fn strip_inline_latex_and_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut in_inline_code = false;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '`' {
            in_inline_code = !in_inline_code;
            out.push(' ');
            i += 1;
            continue;
        }
        if in_inline_code {
            i += 1;
            continue;
        }
        if ch == '\\' {
            // Skip LaTeX command name and optional immediate `{...}` for citations/labels/refs.
            i += 1;
            let cmd_start = i;
            while i < chars.len() && chars[i].is_ascii_alphabetic() {
                i += 1;
            }
            let cmd: String = chars[cmd_start..i].iter().collect();
            // Consume brace-delimited arguments of citation/ref/URL LaTeX commands so citekeys
            // and internal labels are not falsely flagged as misspelled English words.
            if matches!(
                cmd.as_str(),
                "cite"
                    | "citep"
                    | "citet"
                    | "parencite"
                    | "textcite"
                    | "ref"
                    | "eqref"
                    | "label"
                    | "url"
                    | "href"
            ) && i < chars.len()
                && chars[i] == '{'
            {
                let mut depth = 1usize;
                i += 1;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '{' {
                        depth += 1;
                    } else if chars[i] == '}' {
                        depth -= 1;
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        out.push(ch);
        i += 1;
    }

    // Strip http:// or https:// tokens so URLs are not flagged as misspellings.
    out.split_whitespace()
        .filter(|tok| {
            let l = tok.to_ascii_lowercase();
            !(l.starts_with("http://") || l.starts_with("https://") || l.starts_with("doi:"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_word_tokens(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphabetic() || (ch == '-' && !cur.is_empty()) {
            cur.push(ch);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_matches('-').to_string();
            if !trimmed.is_empty() && trimmed.chars().any(char::is_alphabetic) {
                words.push(trimmed);
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_matches('-').to_string();
        if !trimmed.is_empty() && trimmed.chars().any(char::is_alphabetic) {
            words.push(trimmed);
        }
    }
    words
}

fn split_sentences_with_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 1usize;
    let mut cur_line = 1usize;

    for ch in text.chars() {
        if ch == '\n' {
            cur_line += 1;
            cur.push(' ');
            continue;
        }
        if cur.trim().is_empty() && !ch.is_whitespace() {
            start_line = cur_line;
        }
        cur.push(ch);
        if matches!(ch, '.' | '!' | '?') {
            let s = cur.trim().to_string();
            if s.split_whitespace().count() >= 2 {
                out.push((start_line, s));
            }
            cur.clear();
        }
    }
    let tail = cur.trim().to_string();
    if tail.split_whitespace().count() >= 2 {
        out.push((start_line, tail));
    }
    out
}

fn count_passive_clauses(words: &[String]) -> usize {
    let lowers: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut hits = 0usize;
    let mut i = 0usize;
    while i < lowers.len() {
        if BE_AUXILIARIES.contains(&lowers[i].as_str()) {
            // Allow up to 1 intervening adverb (e.g., "was carefully analysed").
            let mut look = i + 1;
            if look < lowers.len()
                && (lowers[look].ends_with("ly")
                    || matches!(lowers[look].as_str(), "not" | "also" | "still" | "often"))
            {
                look += 1;
            }
            if look < lowers.len() && is_past_participle(&lowers[look]) {
                hits += 1;
                i = look + 1;
                continue;
            }
        }
        i += 1;
    }
    hits
}

fn is_past_participle(word: &str) -> bool {
    if IRREGULAR_PARTICIPLES.contains(&word) {
        return true;
    }
    word.len() >= 4
        && word.ends_with("ed")
        && !matches!(
            word,
            "bed" | "red" | "fed" | "need" | "seed" | "speed" | "shed" | "sheds" | "indeed"
        )
}

/// Estimates English syllable count for readability indices (Flesch / Gunning Fog).
#[must_use]
pub fn count_syllables(word: &str) -> usize {
    let clean: String = word
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        return 0;
    }
    if clean.len() <= 3 {
        return 1;
    }

    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y');
    let chars: Vec<char> = clean.chars().collect();
    let mut groups = 0usize;
    let mut prev_vowel = false;
    for &c in &chars {
        let v = is_vowel(c);
        if v && !prev_vowel {
            groups += 1;
        }
        prev_vowel = v;
    }
    // Silent trailing 'e' (except consonant + "le" like "table").
    if clean.ends_with('e') && !clean.ends_with("le") && groups > 1 {
        groups -= 1;
    }
    // Silent "-ed" after non-t/d consonants.
    if clean.ends_with("ed")
        && chars.len() >= 4
        && !matches!(chars[chars.len() - 3], 't' | 'd')
        && groups > 1
    {
        groups -= 1;
    }
    groups.max(1)
}

fn is_gunning_fog_complex(original: &str, lower: &str, syllables: usize) -> bool {
    if syllables < 3 {
        return false;
    }
    // Exclude hyphenated compounds and pure suffixes pushing 2-syllable roots to 3.
    if original.contains('-') {
        return false;
    }
    if lower.ends_with("ing") || lower.ends_with("ed") || lower.ends_with("es") {
        let trimmed = lower
            .trim_end_matches("ing")
            .trim_end_matches("ed")
            .trim_end_matches("es");
        if count_syllables(trimmed) < 3 {
            return false;
        }
    }
    true
}

fn contains_phrase(haystack: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0
            || !haystack[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn truncate_excerpt(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damerau_levenshtein_handles_transposition_and_suggestions() {
        assert_eq!(damerau_levenshtein("teh", "the"), 1);
        assert_eq!(damerau_levenshtein("genomcis", "genomics"), 1);
        assert_eq!(damerau_levenshtein("calibraton", "calibration"), 1);
        assert_eq!(damerau_levenshtein("exome", "exome"), 0);

        let engine = StyleGuardEngine::new(StyleGuardConfig::default());
        let suggs = engine.suggest("genomcis", 5);
        assert!(!suggs.is_empty());
        assert_eq!(suggs[0].candidate, "genomics");
        assert_eq!(suggs[0].edit_distance, 1);

        let suggs2 = engine.suggest("calibraton", 5);
        assert!(suggs2
            .iter()
            .any(|s| s.candidate == "calibration" && s.edit_distance == 1));
    }

    #[test]
    fn styleguard_audits_passive_chains_zombies_cliches_weasels_walls_and_repeats() {
        let text = "\
The genomic cohort was analysed carefully. The variant calls were validated independently. \
It is worth noting that we delve into the the utilisation of groundbreaking pipelines that are very accurate. \
Furthermore, this deliberately constructed academic sentence wall continues across numerous dependent clauses and secondary empirical qualifications so that the cumulative word count exceeds forty words and demonstrates that LexiGuard deterministically detects dense paragraphs that impede rapid scientific comprehension by busy journal referees. \
We analyzed the pediatric samples while optimising the colour palette.";

        let engine = StyleGuardEngine::new(StyleGuardConfig {
            mode: SpellingMode::Uk,
            max_sentence_words: 40,
            max_suggestions: 3,
            custom_dictionary: vec![],
        });
        let report = engine.audit(text);

        assert!(report.passive_count >= 2);
        assert!(report.passive_chain_count >= 1);
        assert!(report.zombie_noun_count >= 1);
        assert!(report.ai_cliche_count >= 2);
        assert!(report.weasel_word_count >= 1);
        assert!(report.sentence_wall_count >= 1);
        assert_eq!(report.repeated_word_count, 1);
        assert!(report.dialect_mismatch_count >= 2); // analyzed + pediatric under UK mode
        assert!(report
            .prose_findings
            .iter()
            .any(|f| f.category == "dialect_consistency"));
        assert!(report.flesch_kincaid_grade > 8.0);
        assert!(report.gunning_fog_index > 10.0);
        assert!(report.flesch_reading_ease.is_finite());

        let md = report.to_markdown();
        assert!(md.contains("LexiGuard Academic Prose & Spelling Audit"));
        assert_eq!(
            report.to_json().get("engine").and_then(JsonValue::as_str),
            Some("LexiGuard")
        );
    }

    #[test]
    fn custom_dictionary_and_us_mode_work_cleanly() {
        let mut engine = StyleGuardEngine::new(StyleGuardConfig {
            mode: SpellingMode::Us,
            ..StyleGuardConfig::default()
        });
        assert!(!engine.is_known_word("catboostx"));
        engine.add_custom_word("catboostx");
        assert!(engine.is_known_word("catboostx"));

        let report = engine
            .audit("We analyzed the pediatric cohort using catboostx and optimized calibration.");
        assert_eq!(report.dialect_mismatch_count, 0);
        assert!(report.spelling_findings.is_empty());
    }

    #[test]
    fn styleguard_supports_all_five_regional_english_variants_with_uk_default() {
        assert_eq!(StyleGuardConfig::default().mode, SpellingMode::Uk);
        assert_eq!(SpellingMode::Uk.as_str(), "en-GB");
        assert_eq!(SpellingMode::parse("en-US"), SpellingMode::Us);
        assert_eq!(SpellingMode::parse("en-IN"), SpellingMode::In);
        assert_eq!(SpellingMode::parse("en-AU"), SpellingMode::Au);
        assert_eq!(SpellingMode::parse("en-ZA"), SpellingMode::Za);

        // en-IN accepts Indian institutional/numeric vocabulary while enforcing Commonwealth spelling
        let in_engine = StyleGuardEngine::new(StyleGuardConfig {
            mode: SpellingMode::In,
            ..StyleGuardConfig::default()
        });
        assert!(in_engine.is_known_word("lakh"));
        assert!(in_engine.is_known_word("crore"));
        assert!(in_engine.is_known_word("rupee"));
        let in_rep = in_engine.audit("The ICMR cohort analysed 2 lakh samples to optimise colour and summarize data with a zip code.");
        assert_eq!(in_rep.dialect_mismatch_count, 1); // summarize -> summarise
        assert!(in_rep
            .prose_findings
            .iter()
            .any(|f| f.category == "regional_lexicon"
                && f.suggestion
                    .as_deref()
                    .is_some_and(|s| s.contains("PIN code"))));

        // en-AU permits "program" while still flagging US "color" / "customize"
        let au_engine = StyleGuardEngine::new(StyleGuardConfig {
            mode: SpellingMode::Au,
            ..StyleGuardConfig::default()
        });
        assert!(au_engine.is_known_word("bushfire"));
        let au_rep =
            au_engine.audit("The CSIRO screening program will customize the color centre.");
        assert_eq!(au_rep.dialect_mismatch_count, 2); // customize + color (NOT program!)

        // en-ZA accepts South African academic/POPIA vocabulary and enforces Commonwealth orthography
        let za_engine = StyleGuardEngine::new(StyleGuardConfig {
            mode: SpellingMode::Za,
            ..StyleGuardConfig::default()
        });
        assert!(za_engine.is_known_word("popia"));
        assert!(za_engine.is_known_word("bursary"));
        assert!(za_engine.is_known_word("veld"));
        let za_rep = za_engine.audit("Under POPIA and HREC clearance, the bursary cohort analysed paediatric colour and a zip code.");
        assert_eq!(za_rep.dialect_mismatch_count, 0);
        assert!(za_rep.spelling_findings.is_empty());
        assert!(za_rep
            .prose_findings
            .iter()
            .any(|f| f.category == "regional_lexicon"
                && f.suggestion
                    .as_deref()
                    .is_some_and(|s| s.contains("postal code"))));
    }
}
