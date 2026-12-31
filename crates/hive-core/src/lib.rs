pub mod backup;
pub mod blood_bridge;
pub mod commercial;
pub mod context_compiler;
pub mod contradiction;
pub mod credential_guard;
pub mod embeddings;
pub mod engram;
pub mod enterprise;
pub mod enterprise_p2;
pub mod enterprise_store;
pub mod enterprise_types;
pub mod extractor;
pub mod federation;
pub mod graph_layout;
pub mod hnsw;
pub mod inbox;
pub mod migrate;
pub mod neural_cache;
pub mod neural_embed;
pub mod node;
pub mod preflight;
pub mod reconfig;
pub mod security;
pub mod self_improve;
pub mod serendipity;
pub mod stigmergy;
pub mod store;
pub mod store_sota;
pub mod taxii;
pub mod tiers;
pub mod turbo_index;
pub mod types;
pub mod vaccine;
pub mod vault;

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
pub use embeddings::{
    cosine_f32, CrossEncoderReranker, Embedder, LocalHashEmbedder, QuantizedVec,
};
pub use neural_cache::CachedEmbedder;
pub use neural_embed::{
    default_model_cache_dir, parse_onnx_embedding_spec, OnnxCrossEncoder, OnnxNeuralEmbedder,
};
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
pub use blood_bridge::{
    discover_blood_binary, is_blood_ffi_linked, quantize_binary_words, rust_batch_cosine_i8,
    rust_batch_hamming, rust_rerank, BloodBridge, BloodForceConfig, BloodForceLink, BloodForceNode,
    BloodHammingMatch, BloodLayoutResult, BloodRankedHit, BloodRerankCandidate, BloodRerankWeights,
    BloodStats, BloodStatusReport,
};
pub use credential_guard::{
    contains_secret, redact_credentials, redact_for_serving, redact_json_value, REDACTED_TOKEN,
};
pub use graph_layout::{
    build_graph_snapshot, compute_graph_layout, rust_barnes_hut_layout, GraphLayoutRequest,
    GraphLayoutResponse, GraphSnapshotCluster, GraphSnapshotEdge, GraphSnapshotNode,
    GraphSnapshotQuery, GraphSnapshotResponse, LayoutBounds, LayoutNodePosition, PinnedCoord,
};
pub use inbox::{
    decide_inbox_item, enqueue_inbox_item, list_inbox_items, InboxCounts, InboxDecideRequest,
    InboxDecideResponse, InboxError, InboxItem, InboxListQuery, InboxListResponse,
};
pub use context_compiler::{
    count_tokens, get_core_memory_block, get_core_memory_history, list_core_memory_blocks,
    pack_context, put_core_memory_block, truncate_to_token_budget, ContextPackRequest,
    ContextPackResponse, ContextPackSections, CoreMemoryBlock, CoreMemoryError,
    CoreMemoryHistoryEntry, CoreMemoryHistoryResponse, CoreMemoryListResponse,
    CoreMemoryPutRequest, CANONICAL_CORE_BLOCKS, TOKENIZER_NAME,
};
pub use extractor::{
    extract_deterministic_candidates, ingest_conversation_with_candidates, parse_iso_date_to_unix,
    parse_slm_json_candidates, ConversationIngestRequest, ConversationIngestResponse,
    ConversationTurn, ExtractedFactCandidate, ExtractionAction, ExtractionCounts,
};
pub use self_improve::{
    build_reuse_candidates, emit_reuse_skill_drafts, evaluate_governance_gate,
    get_self_improve_status, list_self_improve_archive, load_undo_archives_from_store,
    normalize_task_key, persist_undo_archive, restore_self_improve_archive,
    run_self_improve_cycle, PsiPhaseReport, ReuseCandidate, RsiReviewReport,
    SelfImproveArchiveResponse, SelfImproveCycleRecord, SelfImproveCycleRequest,
    SelfImproveCycleResponse, SelfImproveRestoreResponse, SelfImproveState,
    SelfImproveStatusResponse, UndoArchiveEntry, UndoArchiveItem, GO_REQUIRED_GATES,
    RSI_MAX_AUTONOMOUS_LEVEL, SELF_IMPROVE_MODE,
};
pub use serendipity::{
    discover_serendipity_bridges, SerendipityBridge, SerendipityDiscoverRequest,
    SerendipityEvidence, SerendipityQuery, SerendipityResponse,
};
pub use turbo_index::{
    execute_turbo_recall, run_personalized_pagerank, TurboCandidatesEvaluated, TurboHitBreakdown,
    TurboHitRanks, TurboIndex, TurboRecallHit, TurboRecallRequest, TurboRecallResponse,
    TurboSignalAvailability, TurboSignalWeights, TurboSignalsDisclosure,
};
pub use vault::{
    export_json_canvas, generate_obsidian_bases, parse_and_evaluate_base, parse_wikilinks,
    resolve_safe_vault_root, sync_vault, validate_and_import_json_canvas, BaseEvaluatedView,
    CanvasEdge, CanvasNode, CanvasValidationSummary, JsonCanvasDocument, ParsedWikilink,
    VaultBasesEnvelope, VaultBasesQuery, VaultCanvasExportEnvelope, VaultCanvasImportRequest,
    VaultCanvasImportResponse, VaultCanvasQuery, VaultSyncRequest, VaultSyncResponse,
};
