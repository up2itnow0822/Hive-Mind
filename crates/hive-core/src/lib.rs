pub mod embeddings;
pub mod engram;
pub mod federation;
pub mod hnsw;
pub mod node;
pub mod reconfig;
pub mod security;
pub mod stigmergy;
pub mod store;
pub mod taxii;
pub mod tiers;
pub mod types;
pub mod vaccine;

pub use embeddings::{cosine_f32, Embedder, LocalHashEmbedder, QuantizedVec};
pub use engram::{default_federated_policy, EngramActor};
pub use federation::{
    AggregationStrategy, FederatedLearningAggregator, FederatedSkillProposal, FlRoundResult,
};
pub use hnsw::HnswIndex;
pub use node::{
    HeuristicConsolidator, HiveNode, IngestRequest, MitosisSplitResult, NodeStatus,
    SleepConsolidator, SleepCycleReport,
};
pub use reconfig::{HomeostaticController, IndexStrategy, RuntimeProfile, TelemetrySummary};
pub use security::{
    compile_safe_regex, is_overly_broad_regex, validate_outbound_url, DefensiveAntibody,
    DifferentialPrivacy, ImmuneRegistry, PrivacySentry, PromptInjectionGuard, ProvenanceSigner,
};
pub use stigmergy::{StigmergyField, WaggleSignal};
pub use store::{HiveStore, ImportedMemoryEntry};
pub use tiers::{HardSwitchRequest, TierEvolutionPolicy, TierTransition};
pub use types::{
    now_unix_secs, CoarseRoutingManifest, ContradictionAlert, EdgeType, EngramEdge, FeedbackEvent,
    ForageAdmissionReport, ForageCandidate, HiveError, HiveEvent, HiveResult, MemoryKind,
    MemoryTier, PolicyUpdatePacket, PrivacyTier, QueryPacket, RecallBid, RecallCoalition,
    SlaBudget, TlpMarking, TrustZone, FEATURE_DIM,
};
pub use taxii::{build_taxii21_envelope, export_misp_event, MispPushRequest, TaxiiPushRequest};
pub use vaccine::{
    dry_run_verify_vaccine, export_osv_advisory, export_stix21_bundle, verify_web_of_trust_quorum,
    QuickFixAction, VaccineAttestation, VaccineDryRunReport, VaccinePackage, VaccineRevocation,
    VaccineRule,
};
