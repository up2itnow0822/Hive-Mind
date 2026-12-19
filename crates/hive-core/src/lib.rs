pub mod backup;
pub mod commercial;
pub mod contradiction;
pub mod embeddings;
pub mod engram;
pub mod enterprise;
pub mod enterprise_p2;
pub mod enterprise_store;
pub mod enterprise_types;
pub mod federation;
pub mod hnsw;
pub mod migrate;
pub mod node;
pub mod reconfig;
pub mod security;
pub mod stigmergy;
pub mod store;
pub mod taxii;
pub mod tiers;
pub mod types;
pub mod vaccine;

pub use enterprise::{b64url_decode, b64url_encode, compute_audit_entry_hash, ct_eq, OidcJwtClaims};
pub use enterprise_p2::{
    fleet_enroll_signing_bytes, fleet_heartbeat_signing_bytes, fleet_policy_sha256,
    fleet_policy_signing_bytes, marketplace_manifest_sha256, marketplace_manifest_signing_bytes,
    ALLOWED_MARKETPLACE_SCOPES,
};
pub use enterprise_types::{
    default_tenant_id, validate_tenant_id, AuditChainVerificationReport, CreatedApiKeyResponse,
    EnterpriseApiKeyRecord, EnterpriseAuditCheckpoint, EnterpriseAuditEntry, EnterprisePermission,
    EnterprisePrincipal, EnterpriseRole, EnterpriseState, FleetDriftReport, FleetEnrollRequest,
    FleetHeartbeatRequest, FleetNodeRecord, FleetNodeStatus, FleetPolicyBundle, FleetRolloutPlan,
    FleetRolloutStage, InstalledIntegrationRecord, LearningAnalyticsReport, LearningCohortMetric,
    MarketplaceIntegrationManifest, MarketplaceRevocationRecord, RevokedTokenRecord, TenantRecord,
    DEFAULT_TENANT_ID, MIN_K_ANONYMITY,
};

pub use backup::{
    create_verified_backup_from_node, create_verified_backup_from_path, list_backups,
    restore_backup, restore_backup_anchored, verify_backup, verify_backup_anchored,
    BackupCreateReport, BackupManifest, BackupRecallProbe, BackupRestoreReport, BackupSummary,
    BackupVerificationReport,
};
pub use contradiction::{classify_conflict_pair, ConflictAssessment};
pub use embeddings::{cosine_f32, Embedder, LocalHashEmbedder, QuantizedVec};
pub use engram::{default_federated_policy, sha256_hex_str, EngramActor, FEATURE_NAMES};
pub use federation::{
    AggregationStrategy, FederatedLearningAggregator, FederatedSkillProposal, FlRoundResult,
};
pub use hnsw::HnswIndex;
pub use migrate::{
    compute_portable_bundle_sha256, contains_credential_or_private_key, export_memories,
    parse_migration_payload, validate_portable_bundle, ParsedMigrationPayload,
    PORTABLE_SCHEMA_VERSION,
};
pub use node::{
    describe_wire_query_fields, extract_wire_json_fields, HeuristicConsolidator, HiveNode,
    IngestRequest, MitosisSplitResult, NodeStatus, SleepConsolidator, SleepCycleReport,
};
pub use reconfig::{HomeostaticController, IndexStrategy, RuntimeProfile, TelemetrySummary};
pub use security::{
    compile_safe_regex, is_overly_broad_regex, resolve_and_validate_outbound_url,
    validate_outbound_url, DefensiveAntibody, DifferentialPrivacy, ImmuneRegistry, PrivacySentry,
    PromptInjectionGuard, ProvenanceSigner,
};
pub use stigmergy::{StigmergyField, WaggleSignal};
pub use store::{HiveStore, ImportedMemoryEntry};
pub use tiers::{HardSwitchRequest, TierEvolutionPolicy, TierTransition};
pub use types::{
    now_unix_secs, CoarseRoutingManifest, ConflictKind, ContradictionAlert,
    ContradictionDecisionHistoryEntry, ContradictionResolution, ContradictionResolutionAction,
    ContradictionSideBySide, ContradictionStatus, EdgeType, EgressAuditEntry, EgressLifetimeStats,
    EngramCorrectionRequest, EngramDependencyRef, EngramEdge, EngramInspectionDetail,
    EngramListPage, EngramQueryFilter, EngramSummary, FeatureContribution, FederationMode,
    FederationPolicy, FeedbackEvent, ForageAdmissionReport, ForageCandidate, HiveError, HiveEvent,
    HiveResult, MemoryKind, MemoryMutationAudit, MemoryProvenance, MemoryTier,
    MigrationExportResponse, MigrationFormat, MigrationImportRequest, MigrationJobRecord,
    MigrationLossyMapping, PolicyUpdatePacket, PortableBundleV1, PortableEngramV1, PrivacyTier,
    ProvenanceChainNode, ProvenanceInput, QueryPacket, RecallBid, RecallCoalition,
    ReinforcementRecord, ResolveContradictionRequest, RoiArmAggregate, RoiPricingAssumptions,
    RoiSummaryReport, RoiWorkflowComparison, ScoreBreakdown, SlaBudget, SourceRevocationRecord,
    SourceType, TierHistoryEntry, TlpMarking, TrustZone, UsageTelemetryRecord, FEATURE_DIM,
};
pub use taxii::{build_taxii21_envelope, export_misp_event, MispPushRequest, TaxiiPushRequest};
pub use vaccine::{
    dry_run_verify_vaccine, export_osv_advisory, export_stix21_bundle, verify_web_of_trust_quorum,
    QuickFixAction, VaccineAttestation, VaccineDryRunReport, VaccinePackage, VaccineRevocation,
    VaccineRule,
};
