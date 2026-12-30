use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use crate::contradiction::{classify_conflict_pair, ConflictAssessment};
use crate::embeddings::{cosine_f32, QuantizedVec};
use crate::engram::{sha256_hex_str, EngramActor};
use crate::migrate::{
    contradiction_contains_credential, parse_migration_payload,
    portable_engram_contains_credential,
};
use crate::node::{HiveNode, IngestRequest};
use crate::tiers::HardSwitchRequest;
use crate::types::{
    now_unix_secs, ConflictKind, ContradictionDecisionHistoryEntry, ContradictionResolution,
    ContradictionResolutionAction, ContradictionSideBySide, ContradictionStatus, EdgeType,
    EngramCorrectionRequest, EngramDependencyRef, EngramEdge, EngramInspectionDetail,
    EngramListPage, EngramQueryFilter, EngramSummary, HiveError, HiveResult, MemoryKind,
    MemoryMutationAudit, MemoryProvenance, MemoryTier, MigrationExportResponse, MigrationFormat,
    MigrationImportRequest, MigrationJobRecord, MigrationLossyMapping, PrivacyTier,
    ProvenanceChainNode, ProvenanceInput, ResolveContradictionRequest, RoiArmAggregate,
    RoiPricingAssumptions, RoiSummaryReport, RoiWorkflowComparison, SourceRevocationRecord,
    SourceType, TierHistoryEntry, UsageTelemetryRecord, REVOKED_VERIFICATION_STATUS,
};

impl HiveNode {
    // =========================================================================
    // P1.1: Server-Side Memory Inspection & Authorized Lifecycle Operations
    // =========================================================================

    pub(crate) fn engram_to_summary(actor: &EngramActor) -> EngramSummary {
        EngramSummary {
            id: actor.id.clone(),
            node_id: actor.node_id.clone(),
            tenant_id: actor.tenant_id.clone(),
            kind: actor.kind,
            tier: actor.tier,
            tier_locked: actor.tier_locked,
            privacy_tier: actor.privacy_tier,
            content: actor.content.clone(),
            tags: actor.tags.clone(),
            importance: actor.importance,
            q_value: actor.q_value,
            access_count: actor.access_count,
            corroboration_count: actor.corroboration_count,
            quarantined: actor.quarantined,
            is_active: actor.is_active,
            deleted_at: actor.deleted_at,
            superseded_by: actor.superseded_by.clone(),
            created_at: actor.created_at,
            last_activated_at: actor.last_activated_at,
            provenance: actor.provenance.clone(),
            edge_count: actor.edges.len(),
        }
    }

    /// Server-side paginated, filtered, full-text searchable inspection across the ENTIRE dataset.
    /// Uses indexed SQLite + FTS5 when backed by disk (`<500ms` p95 at 100k+ memories) with an
    /// identical in-memory implementation when running transient/in-memory nodes.
    pub fn query_engrams_page(&self, filter: &EngramQueryFilter) -> HiveResult<EngramListPage> {
        if let Some(store) = &self.store {
            return store.query_engrams_page(filter);
        }
        let started = Instant::now();
        let limit = filter.limit.unwrap_or(50).clamp(1, 500);
        let offset = filter.offset.unwrap_or(0);
        let q_tokens: Vec<String> = filter
            .q
            .as_deref()
            .map(|q| {
                q.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|t| !t.is_empty())
                    .map(|t| t.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let tier_f = filter
            .tier
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let priv_f = filter
            .privacy
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let kind_f = filter
            .kind
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let src_f = filter
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let author_f = filter
            .author
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut matched: Vec<&EngramActor> = self
            .engrams
            .values()
            .filter(|e| {
                if !filter.include_deleted && (e.deleted_at.is_some() || e.provenance.revoked) {
                    return false;
                }
                if !filter.include_archived && e.tier == MemoryTier::Archived {
                    return false;
                }
                if let Some(ref tf) = tier_f {
                    if e.tier.as_str() != tf {
                        return false;
                    }
                }
                if let Some(ref pf) = priv_f {
                    if e.privacy_tier.as_str() != pf {
                        return false;
                    }
                }
                if let Some(ref kf) = kind_f {
                    if e.kind.as_str() != kf {
                        return false;
                    }
                }
                if let Some(qf) = filter.quarantined {
                    if e.quarantined != qf {
                        return false;
                    }
                }
                if let Some(sf) = src_f {
                    if e.provenance.source_id != sf {
                        return false;
                    }
                }
                if let Some(af) = author_f {
                    if e.provenance.author_agent != af {
                        return false;
                    }
                }
                if let Some(ref tid) = filter.tenant_id {
                    if !tid.trim().is_empty() && e.tenant_id != tid.trim() {
                        return false;
                    }
                }
                if !q_tokens.is_empty() {
                    if e.deleted_at.is_some() || e.provenance.revoked {
                        return false;
                    }
                    let hay = format!(
                        "{} {} {}",
                        e.content.to_ascii_lowercase(),
                        e.tags.join(" ").to_ascii_lowercase(),
                        e.provenance.source_id.to_ascii_lowercase()
                    );
                    if !q_tokens.iter().all(|tok| hay.contains(tok)) {
                        return false;
                    }
                }
                true
            })
            .collect();

        matched.sort_by(|a, b| {
            let ord = match filter.sort_by.as_deref() {
                Some("created_at") | Some("created_desc") => b.created_at.cmp(&a.created_at),
                Some("created_asc") => a.created_at.cmp(&b.created_at),
                Some("confidence") | Some("q_value") | Some("q_desc") => {
                    b.q_value.total_cmp(&a.q_value)
                }
                Some("q_asc") => a.q_value.total_cmp(&b.q_value),
                Some("id") => a.id.cmp(&b.id),
                _ => b.last_activated_at.cmp(&a.last_activated_at),
            };
            ord.then_with(|| a.id.cmp(&b.id))
        });

        let total_matching = matched.len();
        let items: Vec<EngramSummary> = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(Self::engram_to_summary)
            .collect();
        let returned = items.len();
        let total_in_store = match filter.tenant_id.as_deref() {
            Some(tid) => self.engrams.values().filter(|e| e.tenant_id == tid).count(),
            None => self.engrams.len(),
        };
        Ok(EngramListPage {
            total_matching,
            total_in_store,
            limit,
            offset,
            has_more: offset.saturating_add(returned) < total_matching,
            query_ms: started.elapsed().as_secs_f64() * 1000.0,
            items,
        })
    }

    /// Deep operator inspection of a single memory: full provenance, named score breakdown,
    /// reinforcement history, tier history, outgoing/incoming dependencies, contradictions, and audit trail.
    pub fn inspect_engram(&self, id: &str) -> HiveResult<EngramInspectionDetail> {
        let actor = self
            .engrams
            .get(id)
            .ok_or_else(|| HiveError::NotFound(id.to_string()))?;

        let now = now_unix_secs();
        let dt_secs = (now - actor.last_activated_at).max(0) as f32;
        let recency = (-self.tier_policy.decay_lambda(actor.tier) * dt_secs).exp();
        let importance_norm = (actor.importance as f32 / 10.0).clamp(0.0, 1.0);
        let contra_pen = if actor.superseded_by.is_some() {
            0.65
        } else {
            0.0
        };
        let baseline_feats = [
            1.0_f32, // semantic_similarity at exact match
            0.0,
            actor.q_value,
            recency,
            0.0,
            importance_norm,
            actor.provenance_trust,
            contra_pen,
            0.0,
            0.0,
            0.5,
            1.0,
        ];
        let (_, mut score_breakdown) =
            actor.compute_bid_with_breakdown(&baseline_feats, &self.theta_fed);
        score_breakdown.score_context = "hypothetical_self_match".to_string();
        score_breakdown.explanation = format!(
            "[hypothetical_self_match baseline] {}",
            score_breakdown.explanation
        );

        let mut dependencies: Vec<EngramDependencyRef> = actor
            .edges
            .iter()
            .filter_map(|ed| {
                let target = self.engrams.get(&ed.target_id);
                // Strictly block cross-tenant dependency hydration (C2/C-01)
                if let Some(t) = target {
                    if t.tenant_id != actor.tenant_id {
                        return None;
                    }
                }
                Some(EngramDependencyRef {
                    direction: "outgoing".to_string(),
                    engram_id: ed.target_id.clone(),
                    edge_type: ed.edge_type,
                    weight: ed.weight,
                    content_preview: target
                        .map(|t| t.content.chars().take(120).collect())
                        .unwrap_or_else(|| "[missing target]".into()),
                })
            })
            .collect();

        for other in self
            .engrams
            .values()
            .filter(|o| o.id != id && o.tenant_id == actor.tenant_id)
        {
            if let Some(ed) = other.edges.iter().find(|ed| ed.target_id == id) {
                dependencies.push(EngramDependencyRef {
                    direction: "incoming".to_string(),
                    engram_id: other.id.clone(),
                    edge_type: ed.edge_type,
                    weight: ed.weight,
                    content_preview: other.content.chars().take(120).collect(),
                });
                if dependencies.len() >= 128 {
                    break;
                }
            }
        }

        let provenance_chain = self.get_provenance_chain(id)?;
        let contradictions: Vec<ContradictionResolution> = self
            .contradictions
            .values()
            .filter(|c| {
                c.tenant_id == actor.tenant_id
                    && (c.engram_a_id == id
                        || c.engram_b_id == id
                        || c.merged_engram_id.as_deref() == Some(id))
            })
            .cloned()
            .collect();
        let recent_mutations = self.load_mutation_audit(Some(id), 100)?;

        Ok(EngramInspectionDetail {
            summary: Self::engram_to_summary(actor),
            abstract_form: actor.abstract_form.clone(),
            provenance_sig: actor.provenance_sig.clone(),
            provenance_trust: actor.provenance_trust,
            source_peer: actor.source_peer.clone(),
            last_tier_change_at: actor.last_tier_change_at,
            distinct_sessions: actor.distinct_sessions.clone(),
            score_breakdown,
            provenance_chain,
            reinforcement_history: actor.reinforcement_history.clone(),
            tier_history: actor.tier_history.clone(),
            dependencies,
            contradictions,
            recent_mutations,
        })
    }

    /// Authorized operator correction of a memory's content/metadata with full secondary-index
    /// refresh (HNSW + token index + FTS5) and durable mutation audit record.
    pub fn correct_engram(&mut self, id: &str, req: EngramCorrectionRequest) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let actor_label = req.actor.unwrap_or_else(|| "operator".into());
        let reason = req.reason.unwrap_or_else(|| "operator_correction".into());
        let (updated_actor, before_summary, after_summary, reindex_vec) = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            if actor.provenance.revoked {
                return Err(HiveError::Security(format!(
                    "engram '{id}' belongs to revoked source '{}' and cannot be modified",
                    actor.provenance.source_id
                )));
            }
            let before = format!(
                "content='{}' kind={} privacy={} importance={}",
                actor.content.chars().take(80).collect::<String>(),
                actor.kind.as_str(),
                actor.privacy_tier.as_str(),
                actor.importance
            );
            let mut reindex_vec = false;
            if let Some(new_content) = req.content {
                if new_content.trim().is_empty() {
                    return Err(HiveError::InvalidTransition("corrected content cannot be empty".into()));
                }
                let vec = self.embedder.embed(&new_content);
                actor.quantized = QuantizedVec::from_f32(&vec);
                actor.embedding = vec;
                actor.provenance.content_digest = sha256_hex_str(&new_content);
                let next_rev = increment_revision(actor.provenance.revision.as_deref().unwrap_or("v1"));
                actor.provenance.revision = Some(next_rev);
                actor.provenance_sig = self.signer.sign(&format!("{id}:{new_content}"));
                actor.content = new_content;
                reindex_vec = true;
            }
            if let Some(tags) = req.tags {
                actor.tags = tags;
            }
            if let Some(kind) = req.kind {
                actor.kind = kind;
            }
            if let Some(priv_tier) = req.privacy_tier {
                actor.privacy_tier = priv_tier;
                if priv_tier != PrivacyTier::LocalOnly && actor.abstract_form.is_none() {
                    actor.abstract_form = Some(self.sentry.scrub(&actor.content).0);
                }
            }
            if let Some(imp) = req.importance {
                actor.importance = imp.clamp(1, 10);
            }
            actor.last_activated_at = now;
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            let after = format!(
                "content='{}' kind={} privacy={} importance={} rev={}",
                actor.content.chars().take(80).collect::<String>(),
                actor.kind.as_str(),
                actor.privacy_tier.as_str(),
                actor.importance,
                actor.provenance.revision.as_deref().unwrap_or("v1")
            );
            (actor.clone(), before, after, reindex_vec)
        };
        self.sync_secondary_indexes_for(&updated_actor, reindex_vec);
        self.record_mutation_audit(
            id,
            "correct",
            actor_label,
            reason,
            Some(before_summary),
            Some(after_summary),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(updated_actor)
    }

    pub fn pin_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let snapshot = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            if actor.provenance.revoked || actor.deleted_at.is_some() {
                return Err(HiveError::InvalidTransition(
                    "cannot pin a deleted or revoked memory".into(),
                ));
            }
            let req = HardSwitchRequest {
                target: MemoryTier::Perm,
                lock: true,
                quarantine: false,
                reason: reason.to_string(),
            };
            let _ = actor.hard_switch(&req, now)?;
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            actor.clone()
        };
        self.sync_secondary_indexes_for(&snapshot, false);
        self.record_mutation_audit(
            id,
            "pin",
            actor_name,
            reason,
            None,
            Some("tier=perm tier_locked=true".into()),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(snapshot)
    }

    pub fn quarantine_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let snapshot = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            let req = HardSwitchRequest {
                target: MemoryTier::Temp,
                lock: false,
                quarantine: true,
                reason: reason.to_string(),
            };
            let _ = actor.hard_switch(&req, now)?;
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            actor.clone()
        };
        self.sync_secondary_indexes_for(&snapshot, false);
        self.record_mutation_audit(
            id,
            "quarantine",
            actor_name,
            reason,
            None,
            Some("tier=temp quarantined=true active=false".into()),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(snapshot)
    }

    pub fn forget_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let snapshot = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            let from = actor.tier;
            actor.tier = MemoryTier::Archived;
            actor.is_active = false;
            actor.tier_locked = false;
            actor.last_activated_at = now;
            actor.last_tier_change_at = now;
            actor.tier_history.push(TierHistoryEntry {
                timestamp: now,
                from_tier: from,
                to_tier: MemoryTier::Archived,
                reason: reason.to_string(),
                actor: actor_name.to_string(),
                hard_switch: true,
            });
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            actor.clone()
        };
        self.sync_secondary_indexes_for(&snapshot, false);
        self.record_mutation_audit(
            id,
            "forget",
            actor_name,
            reason,
            None,
            Some("tier=archived active=false".into()),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(snapshot)
    }

    /// Reversible soft-deletion: marks `deleted_at`, deactivates memory, and purges ALL secondary
    /// indexes (`HnswIndex`, `DiscriminativeTokenIndex`, SQLite FTS5) so deleted memories are 100%
    /// unreachable via retrieval or search until explicitly restored.
    pub fn soft_delete_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let snapshot = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            actor.deleted_at = Some(now);
            actor.is_active = false;
            actor.tier_locked = false;
            actor.last_activated_at = now;
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            actor.clone()
        };
        self.sync_secondary_indexes_for(&snapshot, false);
        self.record_mutation_audit(
            id,
            "soft_delete",
            actor_name,
            reason,
            Some("deleted_at=null".into()),
            Some(format!("deleted_at={now} active=false")),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(snapshot)
    }

    /// Reverses a soft-delete, quarantine, or forget action (refuses source-revoked memories).
    pub fn restore_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<EngramActor> {
        let now = now_unix_secs();
        let snapshot = {
            let actor = self
                .engrams
                .get_mut(id)
                .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
            if actor.provenance.revoked {
                return Err(HiveError::Security(format!(
                    "cannot restore engram '{id}': source '{}' is revoked",
                    actor.provenance.source_id
                )));
            }
            let from = actor.tier;
            actor.deleted_at = None;
            actor.quarantined = false;
            actor.is_active = true;
            if actor.tier == MemoryTier::Archived {
                actor.tier = MemoryTier::Short;
                actor.last_tier_change_at = now;
                actor.tier_history.push(TierHistoryEntry {
                    timestamp: now,
                    from_tier: from,
                    to_tier: MemoryTier::Short,
                    reason: format!("restored: {reason}"),
                    actor: actor_name.to_string(),
                    hard_switch: true,
                });
            }
            actor.last_activated_at = now;
            if let Some(store) = &self.store {
                store.upsert_engram(actor)?;
            }
            actor.clone()
        };
        self.sync_secondary_indexes_for(&snapshot, true);
        self.record_mutation_audit(
            id,
            "restore",
            actor_name,
            reason,
            None,
            Some(format!("tier={} active=true deleted_at=null", snapshot.tier.as_str())),
        )?;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(snapshot)
    }

    /// Irreversible hard deletion from RAM, SQLite primary table, FTS5, HNSW, and token index.
    /// Executes atomically against SQLite BEFORE mutating RAM so persistence failures leave zero
    /// divergence between memory and durable storage (B11 closure).
    pub fn hard_delete_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<()> {
        let removed = self
            .engrams
            .get(id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(id.to_string()))?;

        let mut updated_neighbors: Vec<EngramActor> = Vec::new();
        for (oid, other) in &self.engrams {
            if oid == id {
                continue;
            }
            let has_edge = other.edges.iter().any(|e| e.target_id == id);
            let has_sup = other.superseded_by.as_deref() == Some(id);
            if has_edge || has_sup {
                let mut cloned = other.clone();
                cloned.edges.retain(|e| e.target_id != id);
                if cloned.superseded_by.as_deref() == Some(id) {
                    cloned.superseded_by = None;
                }
                updated_neighbors.push(cloned);
            }
        }

        let audit = MemoryMutationAudit {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: now_unix_secs(),
            engram_id: id.to_string(),
            action: "hard_delete".to_string(),
            actor: actor_name.to_string(),
            reason: reason.to_string(),
            before_summary: Some(format!(
                "source={} tier={}",
                removed.provenance.source_id,
                removed.tier.as_str()
            )),
            after_summary: Some("permanently_deleted".into()),
        };

        if let Some(store) = &self.store {
            let neighbor_refs: Vec<&EngramActor> = updated_neighbors.iter().collect();
            store.hard_delete_engram_atomic(id, &neighbor_refs, &audit)?;
        }

        // Only mutate in-memory state AFTER durable SQLite transaction commits.
        self.engrams.remove(id);
        self.hnsw.remove(id);
        self.token_index.remove(id);
        self.turbo_index.remove(id);
        for neighbor in updated_neighbors {
            let nid = neighbor.id.clone();
            self.engrams.insert(nid, neighbor);
        }
        self.mutation_audit.insert(0, audit);
        if self.mutation_audit.len() > 1024 {
            self.mutation_audit.truncate(1024);
        }
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(())
    }

    pub fn load_mutation_audit(
        &self,
        engram_id: Option<&str>,
        limit: usize,
    ) -> HiveResult<Vec<MemoryMutationAudit>> {
        if let Some(store) = &self.store {
            return store.load_mutation_audit(engram_id, limit);
        }
        let mut out: Vec<MemoryMutationAudit> = self
            .mutation_audit
            .iter()
            .filter(|m| engram_id.map(|eid| m.engram_id == eid).unwrap_or(true))
            .take(limit.clamp(1, 5000))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        Ok(out)
    }

    // =========================================================================
    // P1.2: Contradiction Detection & Non-Destructive Side-by-Side Resolution
    // =========================================================================

    fn canonical_conflict_id(id_a: &str, id_b: &str) -> (String, String, String) {
        let (a, b) = if id_a <= id_b {
            (id_a.to_string(), id_b.to_string())
        } else {
            (id_b.to_string(), id_a.to_string())
        };
        let digest = sha256_hex_str(&format!("conflict:{a}:{b}"));
        (format!("cnf-{}", &digest[..16]), a, b)
    }

    pub(crate) fn register_detected_conflict(
        &mut self,
        id_a: &str,
        id_b: &str,
        assessment: &ConflictAssessment,
    ) -> HiveResult<ContradictionResolution> {
        let (cid, a, b) = Self::canonical_conflict_id(id_a, id_b);
        if let Some(existing) = self.contradictions.get(&cid) {
            return Ok(existing.clone());
        }
        let now = now_unix_secs();
        let rec_tenant = self
            .engrams
            .get(&a)
            .map(|e| e.tenant_id.clone())
            .unwrap_or_else(crate::enterprise_types::default_tenant_id);
        let rec = ContradictionResolution {
            id: cid.clone(),
            engram_a_id: a,
            engram_b_id: b,
            conflict_kind: assessment.kind,
            reason: assessment.reason.clone(),
            status: ContradictionStatus::Open,
            winning_engram_id: None,
            merged_engram_id: None,
            resolved_by: None,
            resolution_note: None,
            detected_at: now,
            resolved_at: None,
            history: Vec::new(),
            tenant_id: rec_tenant,
        };
        if let Some(store) = &self.store {
            store.upsert_contradiction(&rec)?;
        }
        self.contradictions.insert(cid, rec.clone());
        Ok(rec)
    }

    /// Scans active memories for contradictions, temporal supersessions, and uncertain hypotheses
    /// without destroying or silently ranking over conflicting evidence.
    pub fn scan_contradictions(&mut self) -> HiveResult<Vec<ContradictionResolution>> {
        self.scan_contradictions_for_tenant(None)
    }

    pub fn scan_contradictions_for_tenant(
        &mut self,
        tenant_id: Option<&str>,
    ) -> HiveResult<Vec<ContradictionResolution>> {
        let active: Vec<(String, String, i64, Vec<f32>, String)> = self
            .engrams
            .values()
            .filter(|e| {
                e.is_active
                    && !e.quarantined
                    && e.deleted_at.is_none()
                    && !e.provenance.revoked
                    && tenant_id.is_none_or(|tid| e.tenant_id == tid)
            })
            .take(500)
            .map(|e| {
                (
                    e.id.clone(),
                    e.content.clone(),
                    e.created_at,
                    e.embedding.clone(),
                    e.tenant_id.clone(),
                )
            })
            .collect();

        let mut discovered = Vec::new();
        let max_deg = self.controller.profile.max_out_degree;
        for i in 0..active.len() {
            for j in (i + 1)..active.len() {
                // Never detect or link contradictions across tenant boundaries (v2.0.0 E2)
                if active[i].4 != active[j].4 {
                    continue;
                }
                let sim = cosine_f32(&active[i].3, &active[j].3);
                if sim < 0.16 {
                    continue;
                }
                let assess = classify_conflict_pair(
                    &active[i].1,
                    &active[j].1,
                    Some(active[i].2),
                    Some(active[j].2),
                );
                if assess.kind != ConflictKind::NoConflict {
                    let rec = self.register_detected_conflict(&active[i].0, &active[j].0, &assess)?;
                    if assess.is_actionable_conflict() {
                        if let Some(ea) = self.engrams.get_mut(&active[i].0) {
                            ea.upsert_edge(active[j].0.clone(), EdgeType::Contradicts, 0.75, max_deg);
                            if let Some(store) = &self.store {
                                store.upsert_engram(ea)?;
                            }
                        }
                        if let Some(eb) = self.engrams.get_mut(&active[j].0) {
                            eb.upsert_edge(active[i].0.clone(), EdgeType::Contradicts, 0.75, max_deg);
                            if let Some(store) = &self.store {
                                store.upsert_engram(eb)?;
                            }
                        }
                    }
                    discovered.push(rec);
                }
            }
        }
        Ok(discovered)
    }

    /// Lists contradictions side-by-side with full sources, dates, tiers, confidence, and history.
    pub fn list_contradictions(
        &self,
        status_filter: Option<ContradictionStatus>,
    ) -> Vec<ContradictionSideBySide> {
        self.list_contradictions_for_tenant(status_filter, None)
    }

    pub fn list_contradictions_for_tenant(
        &self,
        status_filter: Option<ContradictionStatus>,
        tenant_id: Option<&str>,
    ) -> Vec<ContradictionSideBySide> {
        let mut items: Vec<ContradictionSideBySide> = self
            .contradictions
            .values()
            .filter(|c| {
                status_filter.map(|st| c.status == st).unwrap_or(true)
                    && tenant_id.is_none_or(|tid| c.tenant_id == tid)
            })
            .map(|c| ContradictionSideBySide {
                resolution: c.clone(),
                // Defense-in-depth: NEVER hydrate cross-tenant engrams into contradiction summaries (C3/C-01)
                engram_a: self
                    .engrams
                    .get(&c.engram_a_id)
                    .filter(|e| e.tenant_id == c.tenant_id)
                    .map(Self::engram_to_summary),
                engram_b: self
                    .engrams
                    .get(&c.engram_b_id)
                    .filter(|e| e.tenant_id == c.tenant_id)
                    .map(Self::engram_to_summary),
                merged_engram: c
                    .merged_engram_id
                    .as_deref()
                    .and_then(|mid| self.engrams.get(mid))
                    .filter(|e| e.tenant_id == c.tenant_id)
                    .map(Self::engram_to_summary),
            })
            .collect();
        items.sort_by(|a, b| {
            let ta = a.resolution.resolved_at.unwrap_or(a.resolution.detected_at);
            let tb = b.resolution.resolved_at.unwrap_or(b.resolution.detected_at);
            tb.cmp(&ta).then_with(|| a.resolution.id.cmp(&b.resolution.id))
        });
        items
    }

    /// Returns any active superseding memory ID for `engram_id` owned by a contradiction
    /// OTHER than `exclude_conflict_id` (ensures reversal is strictly ownership-aware; B07 closure).
    fn effective_superseder_excluding(
        &self,
        engram_id: &str,
        exclude_conflict_id: &str,
    ) -> Option<String> {
        let mut best: Option<(i64, String)> = None;
        for c in self.contradictions.values() {
            if c.id == exclude_conflict_id {
                continue;
            }
            let ts = c.resolved_at.unwrap_or(c.detected_at);
            match c.status {
                ContradictionStatus::Superseded => {
                    if let Some(ref w) = c.winning_engram_id {
                        let loser = if w == &c.engram_a_id {
                            &c.engram_b_id
                        } else {
                            &c.engram_a_id
                        };
                        if loser == engram_id {
                            if best.as_ref().map(|(bts, _)| ts >= *bts).unwrap_or(true) {
                                best = Some((ts, w.clone()));
                            }
                        }
                    }
                }
                ContradictionStatus::Merged => {
                    if let Some(ref mid) = c.merged_engram_id {
                        if c.engram_a_id == engram_id || c.engram_b_id == engram_id {
                            if best.as_ref().map(|(bts, _)| ts >= *bts).unwrap_or(true) {
                                best = Some((ts, mid.clone()));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        best.map(|(_, sup)| sup)
    }

    /// Resolves (or reverses resolution of) a contradiction while preserving all competing evidence,
    /// with ownership-aware reversal and single-transaction atomic SQLite persistence (B07 & B08 closure).
    pub fn resolve_contradiction(
        &mut self,
        id: &str,
        req: ResolveContradictionRequest,
    ) -> HiveResult<ContradictionResolution> {
        self.resolve_contradiction_by(id, req, None)
    }

    pub fn resolve_contradiction_by(
        &mut self,
        id: &str,
        req: ResolveContradictionRequest,
        ingested_by: Option<&str>,
    ) -> HiveResult<ContradictionResolution> {
        let existing = self
            .contradictions
            .get(id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
        // Defense-in-depth: fail closed if either referenced engram belongs to a different tenant (C3/C-01)
        for eid in [&existing.engram_a_id, &existing.engram_b_id] {
            if let Some(e) = self.engrams.get(eid) {
                if e.tenant_id != existing.tenant_id {
                    return Err(HiveError::Security(format!(
                        "cross-tenant contradiction mutation refused for engram '{eid}'"
                    )));
                }
            }
        }
        let now = now_unix_secs();
        let actor_name = req
            .actor
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "operator".into());
        let note = req.note.clone().unwrap_or_default();
        let mut updated = existing.clone();
        let mut updated_engrams: Vec<EngramActor> = Vec::new();
        let mut audits: Vec<MemoryMutationAudit> = Vec::new();

        match req.action {
            ContradictionResolutionAction::Supersede => {
                let winner = req
                    .winning_engram_id
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        HiveError::InvalidTransition("supersede requires winning_engram_id".into())
                    })?;
                if winner != existing.engram_a_id && winner != existing.engram_b_id {
                    return Err(HiveError::InvalidTransition(
                        "winning_engram_id must match engram_a_id or engram_b_id".into(),
                    ));
                }
                let loser = if winner == existing.engram_a_id {
                    existing.engram_b_id.clone()
                } else {
                    existing.engram_a_id.clone()
                };
                if let Some(loser_actor) = self.engrams.get(&loser).cloned() {
                    let mut l = loser_actor;
                    l.superseded_by = Some(winner.clone());
                    l.last_activated_at = now;
                    updated_engrams.push(l);
                }
                if let Some(winner_actor) = self.engrams.get(&winner).cloned() {
                    let mut w = winner_actor;
                    if w.superseded_by.as_deref() == Some(loser.as_str()) {
                        w.superseded_by = self.effective_superseder_excluding(&winner, id);
                    }
                    let max_deg = self.controller.profile.max_out_degree;
                    w.upsert_edge(loser.clone(), EdgeType::Refines, 0.95, max_deg);
                    updated_engrams.push(w);
                }
                updated.status = ContradictionStatus::Superseded;
                updated.winning_engram_id = Some(winner.clone());
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                audits.push(MemoryMutationAudit {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now,
                    engram_id: loser,
                    action: "contradiction_superseded".into(),
                    actor: actor_name.clone(),
                    reason: note.clone(),
                    before_summary: Some("superseded_by=null".into()),
                    after_summary: Some(format!("superseded_by={winner}")),
                });
            }
            ContradictionResolutionAction::Merge => {
                let merged_text = req
                    .merged_content
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        HiveError::InvalidTransition("merge requires non-empty merged_content".into())
                    })?
                    .to_string();
                let priv_a = self
                    .engrams
                    .get(&existing.engram_a_id)
                    .map(|e| e.privacy_tier)
                    .unwrap_or(PrivacyTier::LocalOnly);
                let priv_b = self
                    .engrams
                    .get(&existing.engram_b_id)
                    .map(|e| e.privacy_tier)
                    .unwrap_or(PrivacyTier::LocalOnly);
                let merged_privacy = strictest_privacy(priv_a, priv_b);
                let mut merged_tags = vec!["contradiction:merged".to_string()];
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(e) = self.engrams.get(eid) {
                        for t in &e.tags {
                            if !merged_tags.contains(t) && merged_tags.len() < 10 {
                                merged_tags.push(t.clone());
                            }
                        }
                    }
                }
                let mut merged_actor = self.ingest(IngestRequest {
                    content: merged_text,
                    abstract_form: None,
                    kind: MemoryKind::Fact,
                    tier: MemoryTier::Long,
                    privacy_tier: merged_privacy,
                    tags: merged_tags,
                    importance: 8,
                    source_peer: Some(format!("merge:{}", self.node_id)),
                    provenance: Some(ProvenanceInput {
                        source_id: Some(format!("contradiction-merge:{}", existing.id)),
                        source_type: Some(SourceType::Derived),
                        source_uri: None,
                        revision: Some("v1".into()),
                        location: Some(format!("contradiction:{}", existing.id)),
                        author_agent: Some(actor_name.clone()),
                        derived_from_ids: vec![
                            existing.engram_a_id.clone(),
                            existing.engram_b_id.clone(),
                        ],
                        is_inferred: true,
                    }),
                    tenant_id: Some(existing.tenant_id.clone()),
                    valid_from: None,
                    valid_to: None,
                })?;
                if let Some(subj) = ingested_by {
                    merged_actor.ingested_by = Some(subj.to_string());
                    if let Some(stored) = self.engrams.get_mut(&merged_actor.id) {
                        stored.ingested_by = Some(subj.to_string());
                        if let Some(store) = &self.store {
                            store.upsert_engram(stored)?;
                        }
                    }
                }
                // Mark both competing records superseded by merged record — preserving both intact!
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(mut orig) = self.engrams.get(eid).cloned() {
                        orig.superseded_by = Some(merged_actor.id.clone());
                        orig.last_activated_at = now;
                        updated_engrams.push(orig);
                    }
                }
                updated.status = ContradictionStatus::Merged;
                updated.winning_engram_id = Some(merged_actor.id.clone());
                updated.merged_engram_id = Some(merged_actor.id.clone());
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                audits.push(MemoryMutationAudit {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now,
                    engram_id: merged_actor.id.clone(),
                    action: "contradiction_merged".into(),
                    actor: actor_name.clone(),
                    reason: note.clone(),
                    before_summary: Some(format!(
                        "parents={},{}",
                        existing.engram_a_id, existing.engram_b_id
                    )),
                    after_summary: Some(format!("merged_id={}", merged_actor.id)),
                });
            }
            ContradictionResolutionAction::RetainBoth => {
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(mut e) = self.engrams.get(eid).cloned() {
                        let owned_by_this = e.superseded_by.as_deref()
                            == Some(existing.engram_a_id.as_str())
                            || e.superseded_by.as_deref() == Some(existing.engram_b_id.as_str())
                            || (existing.merged_engram_id.is_some()
                                && e.superseded_by == existing.merged_engram_id);
                        if owned_by_this {
                            e.superseded_by = self.effective_superseder_excluding(eid, id);
                            e.last_activated_at = now;
                            updated_engrams.push(e);
                        }
                    }
                }
                updated.status = ContradictionStatus::RetainedBoth;
                updated.winning_engram_id = None;
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
            }
            ContradictionResolutionAction::Defer => {
                updated.status = ContradictionStatus::Deferred;
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
            }
            ContradictionResolutionAction::Reverse => {
                // Ownership-aware reversal (B07): ONLY modify `superseded_by` if the current
                // supersession belongs to THIS contradiction, falling back to any other active
                // independent resolution rather than clearing another conflict's state!
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(mut e) = self.engrams.get(eid).cloned() {
                        let owned_by_this = existing
                            .winning_engram_id
                            .as_deref()
                            .is_some_and(|w| e.superseded_by.as_deref() == Some(w))
                            || existing
                                .merged_engram_id
                                .as_deref()
                                .is_some_and(|m| e.superseded_by.as_deref() == Some(m));
                        if owned_by_this {
                            e.superseded_by = self.effective_superseder_excluding(eid, id);
                            e.last_activated_at = now;
                            updated_engrams.push(e);
                        }
                    }
                }
                // Propagate merged-actor cleanup atomically inside the same SQLite transaction (B08)!
                if let Some(mid) = existing.merged_engram_id.clone() {
                    if let Some(mut merged) = self.engrams.get(&mid).cloned() {
                        let from = merged.tier;
                        merged.deleted_at = Some(now);
                        merged.is_active = false;
                        merged.tier = MemoryTier::Archived;
                        merged.tier_locked = false;
                        merged.last_tier_change_at = now;
                        merged.last_activated_at = now;
                        merged.tier_history.push(TierHistoryEntry {
                            timestamp: now,
                            from_tier: from,
                            to_tier: MemoryTier::Archived,
                            reason: format!("reversed merge for contradiction {id}"),
                            actor: actor_name.clone(),
                            hard_switch: true,
                        });
                        updated_engrams.push(merged);
                        audits.push(MemoryMutationAudit {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: now,
                            engram_id: mid,
                            action: "soft_delete".into(),
                            actor: actor_name.clone(),
                            reason: format!("reversed merge for contradiction {id}"),
                            before_summary: Some(format!("tier={}", from.as_str())),
                            after_summary: Some("deleted_at=set active=false".into()),
                        });
                    }
                }
                updated.status = ContradictionStatus::Open;
                updated.winning_engram_id = None;
                updated.merged_engram_id = None;
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                audits.push(MemoryMutationAudit {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now,
                    engram_id: existing.engram_a_id.clone(),
                    action: "contradiction_reversed".into(),
                    actor: actor_name.clone(),
                    reason: note.clone(),
                    before_summary: Some(existing.status.as_str().into()),
                    after_summary: Some("open".into()),
                });
            }
        }

        updated.history.push(ContradictionDecisionHistoryEntry {
            timestamp: now,
            action: req.action,
            actor: actor_name,
            note,
            winning_engram_id: updated.winning_engram_id.clone(),
            merged_engram_id: updated.merged_engram_id.clone(),
        });

        // Commit ALL affected engrams + contradiction row + audits atomically BEFORE mutating RAM!
        if let Some(store) = &self.store {
            let engram_refs: Vec<&EngramActor> = updated_engrams.iter().collect();
            store.persist_contradiction_resolution_atomic(&engram_refs, &updated, &audits)?;
        }

        for actor in updated_engrams {
            let aid = actor.id.clone();
            self.engrams.insert(aid, actor.clone());
            self.sync_secondary_indexes_for(&actor, false);
        }
        for audit in audits {
            self.mutation_audit.insert(0, audit);
        }
        if self.mutation_audit.len() > 1024 {
            self.mutation_audit.truncate(1024);
        }
        self.contradictions.insert(id.to_string(), updated.clone());
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(updated)
    }

    // =========================================================================
    // P1.3: Source Citations, Provenance Chains & Transitive Source Revocation
    // =========================================================================

    /// Strips any number of leading case-insensitive `"peer:"` prefixes (trimming before and
    /// after each strip) with zero per-iteration heap allocation.
    pub(crate) fn strip_repeated_peer_prefix(raw: &str) -> &str {
        let mut cur = raw.trim();
        while let Some(prefix) = cur.get(..5) {
            if prefix.eq_ignore_ascii_case("peer:") {
                cur = cur[5..].trim();
            } else {
                break;
            }
        }
        cur
    }

    /// Canonicalizes any source/peer identifier by trimming whitespace, repeatedly stripping
    /// any number of case-insensitive `"peer:"` prefixes (trimming after each strip), and
    /// lowercasing so revocation & admission cannot be bypassed via double `peer:peer:`,
    /// post-colon whitespace (`peer: <id>`), prefix casing (`PEER:<id>`), or ID casing (`<ID>`) (F5 closure).
    pub(crate) fn canonical_revocation_bare(raw: &str) -> Option<String> {
        let canon = Self::strip_repeated_peer_prefix(raw).to_lowercase();
        if canon.is_empty() {
            None
        } else {
            Some(canon)
        }
    }

    /// Collision-free injective map key `(tenant_id, source_id)` using explicit tenant length prefix (H3/H-05).
    /// Unconditionally prefixes ALL tenants including `"default"` so no `source_id` can collide across tenants.
    pub(crate) fn revocation_map_key(tenant_id: &str, source_id: &str) -> String {
        format!("{}:{tenant_id}:{source_id}", tenant_id.len())
    }

    pub fn engram_belongs_to_tenant(&self, engram_id: &str, tenant_id: &str) -> bool {
        self.engrams
            .get(engram_id)
            .is_some_and(|e| e.tenant_id == tenant_id)
    }

    /// Returns the matching revoked identifier if `source_id` or `source_peer` matches any
    /// revoked source in `tenant_id` under canonical recursive case-insensitive `peer:` normalization (B05 / F5 / E2 closure).
    pub(crate) fn is_source_or_peer_revoked_for_tenant(
        &self,
        source_id: &str,
        source_peer: Option<&str>,
        tenant_id: &str,
    ) -> Option<String> {
        let mut candidates = Vec::with_capacity(2);
        if let Some(b) = Self::canonical_revocation_bare(source_id) {
            candidates.push(b);
        }
        if let Some(sp) = source_peer {
            if let Some(b) = Self::canonical_revocation_bare(sp) {
                if !candidates.contains(&b) {
                    candidates.push(b);
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        for rec in self.revoked_sources.values() {
            if rec.tenant_id != tenant_id {
                continue;
            }
            if let Some(rev_bare) = Self::canonical_revocation_bare(&rec.source_id) {
                if candidates.iter().any(|c| c == &rev_bare) {
                    return Some(rec.source_id.clone());
                }
            }
        }
        None
    }

    /// Single shared provenance-admission policy enforced across normal ingestion (`ingest`),
    /// bulk ingestion (`ingest_fast_bulk`), and cross-agent migration (`import_migration`) (B05 & B06).
    pub fn check_provenance_admission(
        &self,
        prov: &MemoryProvenance,
        extra_edges: &[EngramEdge],
    ) -> HiveResult<()> {
        self.check_provenance_and_peer_admission_for_tenant(
            prov,
            None,
            extra_edges,
            crate::enterprise_types::DEFAULT_TENANT_ID,
        )
    }

    /// Full identity admission check covering BOTH `MemoryProvenance` (`source_id`, `derived_from_ids`,
    /// `verification_status`) AND any separately supplied `source_peer` (B05 closure).
    pub fn check_provenance_and_peer_admission(
        &self,
        prov: &MemoryProvenance,
        source_peer: Option<&str>,
        extra_edges: &[EngramEdge],
    ) -> HiveResult<()> {
        self.check_provenance_and_peer_admission_for_tenant(
            prov,
            source_peer,
            extra_edges,
            crate::enterprise_types::DEFAULT_TENANT_ID,
        )
    }

    /// Tenant-scoped provenance & lineage admission check (B05 / E2 / N1 / NEW-H1 closure).
    pub fn check_provenance_and_peer_admission_for_tenant(
        &self,
        prov: &MemoryProvenance,
        source_peer: Option<&str>,
        extra_edges: &[EngramEdge],
        tenant_id: &str,
    ) -> HiveResult<()> {
        self.check_provenance_and_peer_admission_with_bundle(
            prov,
            source_peer,
            extra_edges,
            tenant_id,
            None,
        )
    }

    /// Full admission check rejecting revoked ancestry, cross-tenant parents, AND unresolved/dangling
    /// `derived_from_ids` / `EdgeType::DerivedFrom` targets (outside `bundle_allowed_ids`) (N1/NEW-H1).
    pub fn check_provenance_and_peer_admission_with_bundle(
        &self,
        prov: &MemoryProvenance,
        source_peer: Option<&str>,
        extra_edges: &[EngramEdge],
        tenant_id: &str,
        bundle_allowed_ids: Option<&HashSet<String>>,
    ) -> HiveResult<()> {
        if !prov.has_canonical_verification_status() {
            return Err(HiveError::Security(format!(
                "non-canonical verification_status '{}': only recorded-origin semantics are permitted",
                prov.verification_status
            )));
        }
        if prov.revoked {
            return Err(HiveError::Security(format!(
                "source '{}' is marked revoked and cannot be admitted",
                prov.source_id
            )));
        }
        if let Some(revoked_match) =
            self.is_source_or_peer_revoked_for_tenant(&prov.source_id, source_peer, tenant_id)
        {
            return Err(HiveError::Security(format!(
                "source or peer identity '{revoked_match}' has been revoked and cannot be admitted"
            )));
        }

        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        for pid in &prov.derived_from_ids {
            if visited.insert(pid.clone()) {
                queue.push_back(pid.clone());
            }
        }
        for ed in extra_edges {
            if ed.edge_type == EdgeType::DerivedFrom && visited.insert(ed.target_id.clone()) {
                queue.push_back(ed.target_id.clone());
            }
        }
        let known_revoked_ids: HashSet<&str> = self
            .revoked_sources
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .flat_map(|r| {
                r.affected_engram_ids
                    .iter()
                    .chain(r.derived_engram_ids.iter())
                    .map(|s| s.as_str())
            })
            .collect();

        while let Some(ancestor_id) = queue.pop_front() {
            if known_revoked_ids.contains(ancestor_id.as_str()) {
                return Err(HiveError::Security(format!(
                    "ancestor memory '{ancestor_id}' belongs to a revoked source lineage and cannot be derived from"
                )));
            }
            if let Some(parent) = self.engrams.get(&ancestor_id) {
                if parent.tenant_id != tenant_id {
                    return Err(HiveError::Security(format!(
                        "cross-tenant derivation rejected: ancestor memory '{ancestor_id}' belongs to another tenant"
                    )));
                }
                if parent.provenance.revoked
                    || self
                        .is_source_or_peer_revoked_for_tenant(
                            &parent.provenance.source_id,
                            parent.source_peer.as_deref(),
                            tenant_id,
                        )
                        .is_some()
                {
                    return Err(HiveError::Security(format!(
                        "ancestor memory '{ancestor_id}' comes from revoked source/peer '{}' and cannot be derived from",
                        parent.provenance.source_id
                    )));
                }
                for gp in &parent.provenance.derived_from_ids {
                    if visited.insert(gp.clone()) {
                        queue.push_back(gp.clone());
                    }
                }
                for ed in &parent.edges {
                    if ed.edge_type == EdgeType::DerivedFrom && visited.insert(ed.target_id.clone()) {
                        queue.push_back(ed.target_id.clone());
                    }
                }
            } else if bundle_allowed_ids.is_none_or(|allowed| !allowed.contains(&ancestor_id)) {
                return Err(HiveError::Security(format!(
                    "unresolved/dangling derivation ancestor '{ancestor_id}' rejected for tenant '{tenant_id}'"
                )));
            }
        }
        Ok(())
    }

    /// Crash-recovery convergence pass executed on startup (`open_persistent_full`).
    /// Strictly scopes transitive derivation closure per `tenant_id` (N1/NEW-H1).
    pub fn reconcile_revoked_sources(&mut self) -> HiveResult<usize> {
        if self.revoked_sources.is_empty() {
            return Ok(0);
        }
        let now = now_unix_secs();
        let mut affected_by_tenant: HashMap<String, HashSet<String>> = HashMap::new();
        for e in self.engrams.values() {
            if e.provenance.revoked
                || self
                    .is_source_or_peer_revoked_for_tenant(
                        &e.provenance.source_id,
                        e.source_peer.as_deref(),
                        &e.tenant_id,
                    )
                    .is_some()
            {
                affected_by_tenant
                    .entry(e.tenant_id.clone())
                    .or_default()
                    .insert(e.id.clone());
            }
        }

        loop {
            let mut added_any = false;
            let new_children: Vec<(String, String)> = self
                .engrams
                .values()
                .filter(|e| {
                    !affected_by_tenant
                        .get(&e.tenant_id)
                        .is_some_and(|s| s.contains(&e.id))
                })
                .filter(|e| {
                    let Some(tenant_affected) = affected_by_tenant.get(&e.tenant_id) else {
                        return false;
                    };
                    e.provenance
                        .derived_from_ids
                        .iter()
                        .any(|pid| tenant_affected.contains(pid))
                        || e.edges.iter().any(|ed| {
                            ed.edge_type == EdgeType::DerivedFrom
                                && tenant_affected.contains(&ed.target_id)
                        })
                })
                .map(|e| (e.tenant_id.clone(), e.id.clone()))
                .collect();
            for (tid, cid) in new_children {
                if affected_by_tenant.entry(tid).or_default().insert(cid) {
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }
        let all_affected: HashSet<String> = affected_by_tenant
            .into_values()
            .flatten()
            .collect();

        let mut healed: Vec<EngramActor> = Vec::new();
        for eid in &all_affected {
            if let Some(actor) = self.engrams.get(eid) {
                let needs_redaction = !actor.provenance.revoked
                    || actor.is_active
                    || !actor.quarantined
                    || actor.source_peer.is_some()
                    || actor.abstract_form.is_some()
                    || !actor.tags.is_empty()
                    || actor.provenance.location.is_some()
                    || actor.provenance.source_uri.is_some()
                    || actor.provenance.verification_status != REVOKED_VERIFICATION_STATUS
                    || !actor.content.starts_with("[REVOKED SOURCE:");
                if needs_redaction {
                    let mut cloned = actor.clone();
                    let sid = cloned.provenance.source_id.clone();
                    cloned.content = format!("[REVOKED SOURCE: {sid}]");
                    cloned.abstract_form = None;
                    cloned.source_peer = None;
                    cloned.tags.clear();
                    cloned.is_active = false;
                    cloned.quarantined = true;
                    cloned.tier_locked = false;
                    cloned.embedding = vec![0.0; cloned.embedding.len()];
                    cloned.quantized = QuantizedVec::from_f32(&cloned.embedding);
                    cloned.provenance.revoked = true;
                    cloned.provenance.revoked_at = Some(cloned.provenance.revoked_at.unwrap_or(now));
                    cloned.provenance.revoked_reason = Some(
                        cloned
                            .provenance
                            .revoked_reason
                            .clone()
                            .unwrap_or_else(|| "startup_revocation_reconciliation".into()),
                    );
                    cloned.provenance.verification_status = REVOKED_VERIFICATION_STATUS.to_string();
                    cloned.provenance.location = None;
                    cloned.provenance.source_uri = None;
                    cloned.provenance.author_agent = "redacted".to_string();
                    cloned.last_activated_at = now;
                    healed.push(cloned);
                }
            }
        }

        if !healed.is_empty() {
            if let Some(store) = &self.store {
                let refs: Vec<&EngramActor> = healed.iter().collect();
                store.upsert_engrams_batch(&refs)?;
            }
            for actor in &healed {
                self.engrams.insert(actor.id.clone(), actor.clone());
            }
        }
        for eid in &all_affected {
            self.hnsw.remove(eid);
            self.token_index.remove(eid);
            self.turbo_index.remove(eid);
        }
        Ok(healed.len())
    }

    /// Cycle-safe breadth-first traversal of a memory's full derivation lineage,
    /// strictly enforcing same-tenant ownership on every traversed ancestor (N1/NEW-H1).
    pub fn get_provenance_chain(&self, engram_id: &str) -> HiveResult<Vec<ProvenanceChainNode>> {
        let root_tenant = self
            .engrams
            .get(engram_id)
            .ok_or_else(|| HiveError::NotFound(engram_id.to_string()))?
            .tenant_id
            .clone();
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut chain = Vec::new();
        queue.push_back((engram_id.to_string(), 0));
        visited.insert(engram_id.to_string());

        while let Some((curr_id, depth)) = queue.pop_front() {
            if depth > 16 {
                continue;
            }
            if let Some(actor) = self.engrams.get(&curr_id) {
                if actor.tenant_id != root_tenant {
                    continue;
                }
                chain.push(ProvenanceChainNode {
                    engram_id: actor.id.clone(),
                    depth,
                    kind: actor.kind,
                    tier: actor.tier,
                    content_preview: actor.content.chars().take(120).collect(),
                    provenance: actor.provenance.clone(),
                });
                let mut parents: Vec<String> = actor.provenance.derived_from_ids.clone();
                for ed in &actor.edges {
                    if ed.edge_type == EdgeType::DerivedFrom && !parents.contains(&ed.target_id) {
                        parents.push(ed.target_id.clone());
                    }
                }
                for pid in parents {
                    if visited.insert(pid.clone()) {
                        queue.push_back((pid, depth + 1));
                    }
                }
            }
        }
        Ok(chain)
    }

    /// Transitively revokes a source: redacts every primary memory AND every derived descendant
    /// memory (across both `provenance.derived_from_ids` and `EdgeType::DerivedFrom`), purges all
    /// secondary indexes (HNSW, token index, FTS5), invalidates cached routing manifests, blocks
    /// future ingestion/imports from the revoked source, and durably logs the revocation & audit trail.
    pub fn revoke_source(
        &mut self,
        source_id: &str,
        reason: &str,
        actor_name: &str,
    ) -> HiveResult<SourceRevocationRecord> {
        self.revoke_source_for_tenant(
            source_id,
            reason,
            actor_name,
            crate::enterprise_types::DEFAULT_TENANT_ID,
        )
    }

    /// Tenant-scoped transitive source revocation (E2 / B05 closure): redacts only primary &
    /// derived memories inside `tenant_id` so revoking a source in Tenant A never alters Tenant B.
    pub fn revoke_source_for_tenant(
        &mut self,
        source_id: &str,
        reason: &str,
        actor_name: &str,
        tenant_id: &str,
    ) -> HiveResult<SourceRevocationRecord> {
        let tid = self.ensure_tenant_active(tenant_id)?;
        let sid = source_id.trim();
        let Some(target_bare) = Self::canonical_revocation_bare(sid) else {
            return Err(HiveError::InvalidTransition("source_id cannot be empty".into()));
        };
        let now = now_unix_secs();

        // 1. Seed with all primary engrams IN THIS TENANT matching `target_bare` under recursive
        //    case-insensitive `peer:` normalization across both `provenance.source_id` and `source_peer`.
        let primary_set: HashSet<String> = self
            .engrams
            .values()
            .filter(|e| e.tenant_id == tid)
            .filter(|e| {
                Self::canonical_revocation_bare(&e.provenance.source_id).as_deref()
                    == Some(target_bare.as_str())
                    || e.source_peer
                        .as_deref()
                        .and_then(Self::canonical_revocation_bare)
                        .as_deref()
                        == Some(target_bare.as_str())
            })
            .map(|e| e.id.clone())
            .collect();

        // 2. Transitive closure over all derived memories within the same tenant
        let mut all_affected: HashSet<String> = primary_set.clone();
        loop {
            let mut added_any = false;
            let new_children: Vec<String> = self
                .engrams
                .values()
                .filter(|e| e.tenant_id == tid && !all_affected.contains(&e.id))
                .filter(|e| {
                    e.provenance
                        .derived_from_ids
                        .iter()
                        .any(|pid| all_affected.contains(pid))
                        || e.edges.iter().any(|ed| {
                            ed.edge_type == EdgeType::DerivedFrom
                                && all_affected.contains(&ed.target_id)
                        })
                })
                .map(|e| e.id.clone())
                .collect();
            for cid in new_children {
                if all_affected.insert(cid) {
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }

        let mut primary_ids: Vec<String> = primary_set.iter().cloned().collect();
        primary_ids.sort();
        let mut derived_ids: Vec<String> = all_affected
            .iter()
            .filter(|id| !primary_set.contains(*id))
            .cloned()
            .collect();
        derived_ids.sort();

        let mut all_ids: Vec<String> = all_affected.into_iter().collect();
        all_ids.sort();
        let mut updated_actors: Vec<EngramActor> = Vec::with_capacity(all_ids.len());
        let mut audits: Vec<MemoryMutationAudit> = Vec::with_capacity(all_ids.len());

        for eid in &all_ids {
            if let Some(mut actor) = self.engrams.get(eid).cloned() {
                actor.content = format!("[REVOKED SOURCE: {sid}]");
                actor.abstract_form = None;
                actor.source_peer = None;
                actor.tags.clear();
                actor.is_active = false;
                actor.quarantined = true;
                actor.tier_locked = false;
                actor.embedding = vec![0.0; actor.embedding.len()];
                actor.quantized = QuantizedVec::from_f32(&actor.embedding);
                actor.provenance.revoked = true;
                actor.provenance.revoked_at = Some(now);
                actor.provenance.revoked_reason = Some(reason.to_string());
                actor.provenance.verification_status = REVOKED_VERIFICATION_STATUS.to_string();
                actor.provenance.location = None;
                actor.provenance.source_uri = None;
                actor.provenance.author_agent = "redacted".to_string();
                actor.last_activated_at = now;
                updated_actors.push(actor);
                audits.push(MemoryMutationAudit {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now,
                    engram_id: eid.clone(),
                    action: "source_revoked".into(),
                    actor: actor_name.to_string(),
                    reason: reason.to_string(),
                    before_summary: Some(format!("source_id={sid}")),
                    after_summary: Some(
                        "revoked=true redacted=true purged_from_indexes=true".into(),
                    ),
                });
            }
        }

        let rec = SourceRevocationRecord {
            source_id: sid.to_string(),
            revoked_at: now,
            reason: reason.to_string(),
            actor: actor_name.to_string(),
            affected_engram_ids: primary_ids,
            derived_engram_ids: derived_ids,
            tenant_id: tid.clone(),
        };

        if let Some(store) = &self.store {
            let refs: Vec<&EngramActor> = updated_actors.iter().collect();
            store.persist_revocation_atomic(&rec, &refs, &audits)?;
        }

        for actor in updated_actors {
            let eid = actor.id.clone();
            self.engrams.insert(eid.clone(), actor);
            self.hnsw.remove(&eid);
            self.token_index.remove(&eid);
            self.turbo_index.remove(&eid);
        }
        for audit in audits {
            self.mutation_audit.insert(0, audit);
        }
        if self.mutation_audit.len() > 1024 {
            self.mutation_audit.truncate(1024);
        }
        let map_key = Self::revocation_map_key(&tid, sid);
        self.revoked_sources.insert(map_key, rec.clone());
        self.cached_manifest = None;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(rec)
    }

    pub fn list_revoked_sources(&self) -> Vec<SourceRevocationRecord> {
        self.list_revoked_sources_for_tenant(None)
    }

    pub fn list_revoked_sources_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Vec<SourceRevocationRecord> {
        let mut list: Vec<SourceRevocationRecord> = self
            .revoked_sources
            .values()
            .filter(|r| tenant_id.is_none_or(|tid| r.tenant_id == tid))
            .cloned()
            .collect();
        list.sort_by(|a, b| b.revoked_at.cmp(&a.revoked_at));
        list
    }

    // =========================================================================
    // P1.4: Matched-Task Token & Cost Savings ROI Accounting
    // =========================================================================

    pub fn record_usage_telemetry(&mut self, mut rec: UsageTelemetryRecord) -> HiveResult<()> {
        if rec.task_id.trim().is_empty() || rec.arm.trim().is_empty() {
            return Err(HiveError::InvalidTransition(
                "usage telemetry requires non-empty task_id and arm".into(),
            ));
        }
        if rec.id.trim().is_empty() {
            rec.id = uuid::Uuid::new_v4().to_string();
        }
        if rec.timestamp == 0 {
            rec.timestamp = now_unix_secs();
        }
        if let Some(store) = &self.store {
            store.upsert_usage_telemetry(&rec)?;
        }
        if let Some(existing) = self
            .usage_telemetry
            .iter_mut()
            .find(|r| r.tenant_id == rec.tenant_id && r.task_id == rec.task_id && r.arm == rec.arm)
        {
            *existing = rec;
        } else {
            self.usage_telemetry.push(rec);
        }
        Ok(())
    }

    pub fn compute_roi_summary(&self, pricing_opt: Option<RoiPricingAssumptions>) -> RoiSummaryReport {
        self.compute_roi_summary_for_tenant(pricing_opt, None)
    }

    pub fn compute_roi_summary_for_tenant(
        &self,
        pricing_opt: Option<RoiPricingAssumptions>,
        tenant_id: Option<&str>,
    ) -> RoiSummaryReport {
        let pricing = pricing_opt.unwrap_or_default();
        let records: Vec<UsageTelemetryRecord> = self
            .usage_telemetry
            .iter()
            .filter(|r| tenant_id.is_none_or(|tid| r.tenant_id == tid))
            .cloned()
            .collect();
        let records = &records;

        let compute_costs = |r: &UsageTelemetryRecord| -> (f64, f64, f64) {
            let llm_usd = (r.input_tokens as f64 / 1_000_000.0) * pricing.input_usd_per_1m_tokens
                + (r.cached_input_tokens as f64 / 1_000_000.0)
                    * pricing.cached_input_usd_per_1m_tokens
                + (r.output_tokens as f64 / 1_000_000.0) * pricing.output_usd_per_1m_tokens
                + (r.embedding_tokens as f64 / 1_000_000.0) * pricing.embedding_usd_per_1m_tokens;
            let op_usd = if r.hive_operating_cost_usd > 0.0 {
                r.hive_operating_cost_usd
            } else {
                (r.hive_ops as f64 / 1_000.0) * pricing.hive_infra_usd_per_1k_ops
            };
            (llm_usd, op_usd, llm_usd + op_usd)
        };

        let aggregate_arm = |arm_name: &str, slice: &[&UsageTelemetryRecord]| -> RoiArmAggregate {
            let count = slice.len();
            let successes = slice.iter().filter(|r| r.task_succeeded).count();
            let mut in_tok = 0u64;
            let mut cached_tok = 0u64;
            let mut out_tok = 0u64;
            let mut emb_tok = 0u64;
            let mut retries_sum = 0u64;
            let mut lat_sum = 0.0_f64;
            let mut llm_sum = 0.0_f64;
            let mut op_sum = 0.0_f64;
            let mut tot_sum = 0.0_f64;
            for r in slice {
                in_tok += r.input_tokens;
                cached_tok += r.cached_input_tokens;
                out_tok += r.output_tokens;
                emb_tok += r.embedding_tokens;
                retries_sum += r.retries as u64;
                lat_sum += r.latency_ms;
                let (llm_c, op_c, tot_c) = compute_costs(r);
                llm_sum += llm_c;
                op_sum += op_c;
                tot_sum += tot_c;
            }
            let n = count.max(1) as f64;
            RoiArmAggregate {
                arm: arm_name.to_string(),
                tasks_evaluated: count,
                tasks_succeeded: successes,
                success_rate: if count > 0 { successes as f64 / n } else { 0.0 },
                total_input_tokens: in_tok,
                total_cached_input_tokens: cached_tok,
                total_output_tokens: out_tok,
                total_embedding_tokens: emb_tok,
                total_retries: retries_sum,
                mean_latency_ms: if count > 0 { lat_sum / n } else { 0.0 },
                llm_cost_usd: llm_sum,
                hive_operating_cost_usd: op_sum,
                total_cost_usd: tot_sum,
                cost_per_successful_task_usd: if successes > 0 {
                    tot_sum / (successes as f64)
                } else {
                    tot_sum
                },
            }
        };

        let mut wf_names: Vec<String> = records
            .iter()
            .map(|r| r.workflow.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        wf_names.sort();

        let mut workflows = Vec::new();
        for wf in &wf_names {
            let no_mem_s: Vec<&UsageTelemetryRecord> = records
                .iter()
                .filter(|r| &r.workflow == wf && r.arm == "no_memory")
                .collect();
            let rag_s: Vec<&UsageTelemetryRecord> = records
                .iter()
                .filter(|r| &r.workflow == wf && r.arm == "flat_rag")
                .collect();
            let hive_s: Vec<&UsageTelemetryRecord> = records
                .iter()
                .filter(|r| &r.workflow == wf && r.arm == "hive_mind")
                .collect();
            let no_memory = aggregate_arm("no_memory", &no_mem_s);
            let flat_rag = aggregate_arm("flat_rag", &rag_s);
            let hive_mind = aggregate_arm("hive_mind", &hive_s);
            let gross_saved = no_memory.llm_cost_usd - hive_mind.llm_cost_usd;
            let net_saved = no_memory.total_cost_usd - hive_mind.total_cost_usd;
            let net_pct = if no_memory.total_cost_usd > 0.0 {
                (net_saved / no_memory.total_cost_usd) * 100.0
            } else {
                0.0
            };
            let net_rag_pct = if flat_rag.total_cost_usd > 0.0 {
                ((flat_rag.total_cost_usd - hive_mind.total_cost_usd) / flat_rag.total_cost_usd)
                    * 100.0
            } else {
                0.0
            };
            let quality_delta_pp = (hive_mind.success_rate - no_memory.success_rate) * 100.0;
            workflows.push(RoiWorkflowComparison {
                workflow: wf.clone(),
                no_memory,
                flat_rag,
                hive_mind,
                gross_savings_vs_no_memory_usd: gross_saved,
                net_savings_vs_no_memory_usd: net_saved,
                net_cost_reduction_vs_no_memory_pct: net_pct,
                net_cost_reduction_vs_flat_rag_pct: net_rag_pct,
                quality_delta_vs_no_memory_pp: quality_delta_pp,
            });
        }

        let all_no_mem: Vec<&UsageTelemetryRecord> =
            records.iter().filter(|r| r.arm == "no_memory").collect();
        let all_rag: Vec<&UsageTelemetryRecord> =
            records.iter().filter(|r| r.arm == "flat_rag").collect();
        let all_hive: Vec<&UsageTelemetryRecord> =
            records.iter().filter(|r| r.arm == "hive_mind").collect();

        let overall_no_memory = aggregate_arm("no_memory", &all_no_mem);
        let overall_flat_rag = aggregate_arm("flat_rag", &all_rag);
        let overall_hive_mind = aggregate_arm("hive_mind", &all_hive);

        let overall_gross = overall_no_memory.llm_cost_usd - overall_hive_mind.llm_cost_usd;
        let overall_net = overall_no_memory.total_cost_usd - overall_hive_mind.total_cost_usd;
        let overall_net_pct = if overall_no_memory.total_cost_usd > 0.0 {
            (overall_net / overall_no_memory.total_cost_usd) * 100.0
        } else {
            0.0
        };
        let overall_net_rag_pct = if overall_flat_rag.total_cost_usd > 0.0 {
            ((overall_flat_rag.total_cost_usd - overall_hive_mind.total_cost_usd)
                / overall_flat_rag.total_cost_usd)
                * 100.0
        } else {
            0.0
        };
        let overall_quality_pp =
            (overall_hive_mind.success_rate - overall_no_memory.success_rate) * 100.0;

        RoiSummaryReport {
            pricing,
            workflows,
            overall_no_memory,
            overall_flat_rag,
            overall_hive_mind,
            overall_gross_savings_usd: overall_gross,
            overall_net_savings_usd: overall_net,
            overall_net_cost_reduction_pct: overall_net_pct,
            overall_net_cost_reduction_vs_flat_rag_pct: overall_net_rag_pct,
            overall_quality_delta_pp: overall_quality_pp,
            total_telemetry_records: records.len(),
        }
    }

    pub fn export_roi_csv(&self, pricing_opt: Option<RoiPricingAssumptions>) -> String {
        self.export_roi_csv_for_tenant(pricing_opt, None)
    }

    pub fn export_roi_csv_for_tenant(
        &self,
        pricing_opt: Option<RoiPricingAssumptions>,
        tenant_id: Option<&str>,
    ) -> String {
        let p = pricing_opt.unwrap_or_default();
        let mut out = String::new();
        out.push_str(&format!(
            "# effective_date={},model={},input_usd_per_1m={:.4},cached_usd_per_1m={:.4},output_usd_per_1m={:.4},embedding_usd_per_1m={:.4},hive_infra_usd_per_1k_ops={:.4}\n",
            p.effective_date,
            p.model_name,
            p.input_usd_per_1m_tokens,
            p.cached_input_usd_per_1m_tokens,
            p.output_usd_per_1m_tokens,
            p.embedding_usd_per_1m_tokens,
            p.hive_infra_usd_per_1k_ops
        ));
        out.push_str(
            "id,timestamp,workflow,task_id,arm,input_tokens,cached_input_tokens,output_tokens,embedding_tokens,hive_ops,retries,latency_ms,task_succeeded,llm_cost_usd,hive_operating_cost_usd,total_cost_usd\n",
        );
        for r in self
            .usage_telemetry
            .iter()
            .filter(|r| tenant_id.is_none_or(|tid| r.tenant_id == tid))
        {
            let llm_usd = (r.input_tokens as f64 / 1_000_000.0) * p.input_usd_per_1m_tokens
                + (r.cached_input_tokens as f64 / 1_000_000.0) * p.cached_input_usd_per_1m_tokens
                + (r.output_tokens as f64 / 1_000_000.0) * p.output_usd_per_1m_tokens
                + (r.embedding_tokens as f64 / 1_000_000.0) * p.embedding_usd_per_1m_tokens;
            let op_usd = if r.hive_operating_cost_usd > 0.0 {
                r.hive_operating_cost_usd
            } else {
                (r.hive_ops as f64 / 1_000.0) * p.hive_infra_usd_per_1k_ops
            };
            let total_usd = llm_usd + op_usd;
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{:.3},{},{:.8},{:.8},{:.8}\n",
                csv_escape(&r.id),
                r.timestamp,
                csv_escape(&r.workflow),
                csv_escape(&r.task_id),
                csv_escape(&r.arm),
                r.input_tokens,
                r.cached_input_tokens,
                r.output_tokens,
                r.embedding_tokens,
                r.hive_ops,
                r.retries,
                r.latency_ms,
                r.task_succeeded,
                llm_usd,
                op_usd,
                total_usd
            ));
        }
        out
    }

    // =========================================================================
    // P1.5: Cross-Agent Portable Migration (Export, Dry-Run, Resume, Rollback)
    // =========================================================================

    pub fn export_migration(&self, format: MigrationFormat) -> HiveResult<MigrationExportResponse> {
        self.export_migration_with_ceiling(format, None)
    }

    pub fn export_migration_with_ceiling(
        &self,
        format: MigrationFormat,
        max_privacy_tier: Option<PrivacyTier>,
    ) -> HiveResult<MigrationExportResponse> {
        self.export_migration_for_tenant(format, max_privacy_tier, None)
    }

    pub fn export_migration_for_tenant(
        &self,
        format: MigrationFormat,
        max_privacy_tier: Option<PrivacyTier>,
        tenant_id: Option<&str>,
    ) -> HiveResult<MigrationExportResponse> {
        let all_engrams: Vec<&EngramActor> = self
            .engrams
            .values()
            .filter(|e| tenant_id.is_none_or(|tid| e.tenant_id == tid))
            .collect();
        let all_contradictions: Vec<ContradictionResolution> = self
            .contradictions
            .values()
            .filter(|c| tenant_id.is_none_or(|tid| c.tenant_id == tid))
            .cloned()
            .collect();
        crate::migrate::export_memories_with_ceiling(
            &self.node_id,
            &all_engrams,
            &all_contradictions,
            format,
            max_privacy_tier,
        )
    }

    pub fn import_migration(&mut self, req: MigrationImportRequest) -> HiveResult<MigrationJobRecord> {
        self.import_migration_by(req, None)
    }

    pub fn import_migration_by(
        &mut self,
        req: MigrationImportRequest,
        ingested_by: Option<&str>,
    ) -> HiveResult<MigrationJobRecord> {
        let now = now_unix_secs();
        let payload_sha256 = sha256_hex_str(&req.payload);
        let parsed = parse_migration_payload(req.format, &req.payload)?;
        let total_records = parsed.engrams.len();
        let mut lossy_mappings = parsed.lossy_mappings;

        let import_tenant = match req.tenant_id.as_deref() {
            Some(t) => self.ensure_tenant_active(t)?,
            None => crate::enterprise_types::default_tenant_id(),
        };
        let resume_requested = req
            .resume_job_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (job_id, mut job, is_resuming) = if let Some(rid) = resume_requested {
            // Strictly scope lookup to (import_tenant, rid) via composite map key so tenants can NEVER
            // probe or collide with another tenant's job IDs at ANY resume_offset (N4/NEW-L1).
            let lookup_key = crate::store::migration_job_map_key(&import_tenant, rid);
            if let Some(existing) = self.migration_jobs.get(&lookup_key).cloned() {
                if existing.tenant_id != import_tenant {
                    return Err(HiveError::NotFound(format!(
                        "migration job '{rid}' not found"
                    )));
                }
                if existing.status != "in_progress" {
                    return Err(HiveError::InvalidTransition(format!(
                        "cannot resume migration job '{rid}' in status '{}' (must be 'in_progress')",
                        existing.status
                    )));
                }
                if existing.format != req.format {
                    return Err(HiveError::Security(format!(
                        "resume_job_id '{rid}' format mismatch: job={}, request={}",
                        existing.format.as_str(),
                        req.format.as_str()
                    )));
                }
                let valid_existing_sha = existing.payload_sha256.len() == 64
                    && existing
                        .payload_sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit());
                if !valid_existing_sha {
                    return Err(HiveError::Security(format!(
                        "cannot resume legacy or unbound migration job '{rid}': persisted payload_sha256 is missing or invalid"
                    )));
                }
                if existing.payload_sha256 != payload_sha256 {
                    return Err(HiveError::Security(format!(
                        "resume_job_id '{rid}' payload SHA-256 mismatch: expected {}, got {payload_sha256}",
                        existing.payload_sha256
                    )));
                }
                if existing.total_records != total_records {
                    return Err(HiveError::Security(format!(
                        "resume_job_id '{rid}' total_records mismatch: job={}, payload={total_records}",
                        existing.total_records
                    )));
                }
                (rid.to_string(), existing, true)
            } else if req.resume_offset.unwrap_or(0) == 0 {
                let fresh = MigrationJobRecord {
                    job_id: rid.to_string(),
                    format: req.format,
                    direction: "import".into(),
                    status: if req.dry_run {
                        "dry_run".into()
                    } else {
                        "in_progress".into()
                    },
                    created_at: now,
                    updated_at: now,
                    payload_sha256: payload_sha256.clone(),
                    total_records,
                    processed_records: 0,
                    imported_count: 0,
                    skipped_duplicates: 0,
                    rejected_secrets_or_revoked: 0,
                    contradiction_count: 0,
                    imported_engram_ids: Vec::new(),
                    imported_contradiction_ids: Vec::new(),
                    id_mappings: HashMap::new(),
                    lossy_mappings: Vec::new(),
                    privacy_widening_blocked: 0,
                    tenant_id: import_tenant.clone(),
                };
                (rid.to_string(), fresh, false)
            } else {
                return Err(HiveError::NotFound(format!(
                    "migration job '{rid}' not found"
                )));
            }
        } else {
            if let Some(off) = req.resume_offset {
                if off != 0 {
                    return Err(HiveError::InvalidTransition(format!(
                        "fresh migration import without an existing bound resume_job_id cannot start at non-zero resume_offset ({off})"
                    )));
                }
            }
            let new_id = format!("mig-{}", uuid::Uuid::new_v4());
            let fresh = MigrationJobRecord {
                job_id: new_id.clone(),
                format: req.format,
                direction: "import".into(),
                status: if req.dry_run {
                    "dry_run".into()
                } else {
                    "in_progress".into()
                },
                created_at: now,
                updated_at: now,
                payload_sha256: payload_sha256.clone(),
                total_records,
                processed_records: 0,
                imported_count: 0,
                skipped_duplicates: 0,
                rejected_secrets_or_revoked: 0,
                contradiction_count: 0,
                imported_engram_ids: Vec::new(),
                imported_contradiction_ids: Vec::new(),
                id_mappings: HashMap::new(),
                lossy_mappings: Vec::new(),
                privacy_widening_blocked: 0,
                tenant_id: import_tenant.clone(),
            };
            (new_id, fresh, false)
        };

        let start_offset = match req.resume_offset {
            Some(off) if off != job.processed_records => {
                return Err(HiveError::InvalidTransition(format!(
                    "resume_offset ({off}) disagrees with persisted job.processed_records ({})",
                    job.processed_records
                )));
            }
            Some(off) => off.min(total_records),
            None => job.processed_records.min(total_records),
        };
        let batch_cap = req.max_items_per_batch.unwrap_or(total_records).max(1);
        let end_offset = start_offset.saturating_add(batch_cap).min(total_records);

        // Full-bundle transitive revocation closure (B05/N1/NEW-H1) BEFORE chunk processing.
        let bundle_raw_ids: HashSet<String> = parsed
            .engrams
            .iter()
            .map(|item| item.id.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut bundle_revoked_ids: HashSet<String> = HashSet::new();
        for item in &parsed.engrams {
            let mut probe_prov = item.provenance.clone();
            if req.format != MigrationFormat::HivePortableV1 {
                probe_prov.enforce_canonical_verification_status();
            }
            if item.provenance.revoked
                || self
                    .is_source_or_peer_revoked_for_tenant(
                        &item.provenance.source_id,
                        None,
                        &job.tenant_id,
                    )
                    .is_some()
                || self
                    .check_provenance_and_peer_admission_with_bundle(
                        &probe_prov,
                        None,
                        &item.edges,
                        &job.tenant_id,
                        Some(&bundle_raw_ids),
                    )
                    .is_err()
            {
                if !item.id.trim().is_empty() {
                    bundle_revoked_ids.insert(item.id.clone());
                }
            }
        }
        loop {
            let mut added = false;
            for item in &parsed.engrams {
                if item.id.trim().is_empty() || bundle_revoked_ids.contains(&item.id) {
                    continue;
                }
                let derived_from_revoked = item
                    .provenance
                    .derived_from_ids
                    .iter()
                    .any(|pid| bundle_revoked_ids.contains(pid))
                    || item.edges.iter().any(|ed| {
                        ed.edge_type == EdgeType::DerivedFrom
                            && bundle_revoked_ids.contains(&ed.target_id)
                    });
                if derived_from_revoked {
                    bundle_revoked_ids.insert(item.id.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        // Durable, immutable COMPLETE `id_mappings` across 0..total_records + full-bundle
        // destination-ID reservations across active `in_progress` jobs (B10 closure):
        // - Fresh jobs compute the full bundle mapping ONCE at offset 0 while respecting BOTH
        //   already-persisted `self.engrams` IDs AND destination IDs reserved by any other active
        //   `in_progress` migration job (`self.migration_reservations` + active `migration_jobs`).
        // - Resumed jobs MUST reuse persisted `job.id_mappings` verbatim (never recomputing) and
        //   fail closed if any payload ID is unbound or if any destination ID became occupied.
        let mut new_job_reservations: Vec<String> = Vec::new();
        let job_map_key = crate::store::migration_job_map_key(&import_tenant, &job_id);
        let legacy_default_job = import_tenant == crate::enterprise_types::DEFAULT_TENANT_ID;
        let complete_id_map: HashMap<String, String> = if is_resuming {
            for (idx, item) in parsed.engrams.iter().enumerate() {
                let raw_id = item.id.trim();
                if !raw_id.is_empty() && !job.id_mappings.contains_key(raw_id) {
                    return Err(HiveError::Security(format!(
                        "cannot resume migration job '{job_id}': persisted id_mappings lacks binding for record #{idx} ('{raw_id}')"
                    )));
                }
            }
            job.id_mappings.clone()
        } else {
            let mut computed: HashMap<String, String> = HashMap::with_capacity(parsed.engrams.len());
            let mut reserved_ids: HashSet<String> = self.engrams.keys().cloned().collect();
            for (eid, holder) in &self.migration_reservations {
                if holder != &job_map_key && !(legacy_default_job && holder == &job_id) {
                    reserved_ids.insert(eid.clone());
                }
            }
            for (other_key, other_job) in &self.migration_jobs {
                if other_key != &job_map_key && other_job.status == "in_progress" {
                    for mapped_dest in other_job.id_mappings.values() {
                        reserved_ids.insert(mapped_dest.clone());
                    }
                }
            }
            let mut planned_res_set: HashSet<String> = HashSet::new();
            for (idx, item) in parsed.engrams.iter().enumerate() {
                let raw_id = item.id.trim();
                if raw_id.is_empty() || computed.contains_key(raw_id) {
                    continue;
                }
                let digest = if item.provenance.content_digest.is_empty() {
                    sha256_hex_str(&item.content)
                } else {
                    item.provenance.content_digest.clone()
                };
                // Scope duplicate detection strictly to `import_tenant` (eliminates cross-tenant existence oracle, C3/H-05)
                let is_existing_identical_dup = self.engrams.get(raw_id).is_some_and(|ex| {
                    ex.tenant_id == import_tenant
                        && ex.deleted_at.is_none()
                        && ex.provenance.content_digest == digest
                });
                let assigned = if is_existing_identical_dup {
                    raw_id.to_string()
                } else if !reserved_ids.contains(raw_id) {
                    raw_id.to_string()
                } else {
                    let mut nonce = 0u32;
                    loop {
                        let cand = format!(
                            "mig-{}",
                            &sha256_hex_str(&format!("{job_id}:{idx}:{raw_id}:{nonce}"))[..24]
                        );
                        if !reserved_ids.contains(&cand) {
                            break cand;
                        }
                        nonce += 1;
                    }
                };
                reserved_ids.insert(assigned.clone());
                if !is_existing_identical_dup && planned_res_set.insert(assigned.clone()) {
                    new_job_reservations.push(assigned.clone());
                }
                computed.insert(raw_id.to_string(), assigned);
            }
            job.id_mappings = computed.clone();
            computed
        };

        let mut existing_digest_keys: HashSet<(String, String)> =
            if req.format == MigrationFormat::HivePortableV1 {
                HashSet::new()
            } else {
                self.engrams
                    .values()
                    .filter(|e| e.tenant_id == import_tenant && e.deleted_at.is_none())
                    .map(|e| {
                        (
                            e.provenance.content_digest.clone(),
                            e.provenance.source_id.clone(),
                        )
                    })
                    .collect()
            };

        let mut pending_actors: Vec<EngramActor> = Vec::new();
        let mut batch_imported_ids: Vec<String> = Vec::new();
        let mut batch_assigned_ids: HashSet<String> = HashSet::new();

        for (idx, mut item) in parsed
            .engrams
            .into_iter()
            .enumerate()
            .skip(start_offset)
            .take(end_offset - start_offset)
        {
            job.processed_records += 1;

            // 1. Complete serialized credential scan (B04)
            if portable_engram_contains_credential(&item)? {
                job.rejected_secrets_or_revoked += 1;
                lossy_mappings.push(MigrationLossyMapping {
                    source_ref: if item.id.is_empty() {
                        format!("item#{idx}")
                    } else {
                        item.id.clone()
                    },
                    field: "serialized_record".into(),
                    reason: "refused credential or private-key material across serialized fields during migration".into(),
                });
                continue;
            }

            // 2. Canonical trust-boundary verification status (B06)
            if req.format == MigrationFormat::HivePortableV1
                && !item.provenance.has_canonical_verification_status()
            {
                return Err(HiveError::Security(format!(
                    "portable engram '{}' carries non-canonical verification_status '{}'",
                    item.id, item.provenance.verification_status
                )));
            }
            item.provenance.enforce_canonical_verification_status();

            // 3. Shared full-lineage revocation + same-tenant/non-dangling derivation admission (B05/N1/NEW-H1)
            let revoked_by_bundle =
                !item.id.trim().is_empty() && bundle_revoked_ids.contains(&item.id);
            if revoked_by_bundle
                || self
                    .check_provenance_and_peer_admission_with_bundle(
                        &item.provenance,
                        None,
                        &item.edges,
                        &job.tenant_id,
                        Some(&bundle_raw_ids),
                    )
                    .is_err()
            {
                job.rejected_secrets_or_revoked += 1;
                lossy_mappings.push(MigrationLossyMapping {
                    source_ref: item.id.clone(),
                    field: "provenance".into(),
                    reason: format!(
                        "refused memory from revoked source or revoked ancestry ('{}')",
                        item.provenance.source_id
                    ),
                });
                continue;
            }

            // 4. Enforce strict privacy non-widening ceiling
            let mut privacy_tier = item.privacy_tier;
            if let Some(ceiling) = req.max_privacy_tier {
                if privacy_rank(privacy_tier) > privacy_rank(ceiling) {
                    job.privacy_widening_blocked += 1;
                    lossy_mappings.push(MigrationLossyMapping {
                        source_ref: item.id.clone(),
                        field: "privacy_tier".into(),
                        reason: format!(
                            "clamped privacy_tier from '{}' down to ceiling '{}' (non-widening)",
                            privacy_tier.as_str(),
                            ceiling.as_str()
                        ),
                    });
                    privacy_tier = ceiling;
                }
            }

            // 5. Duplicate detection & idempotent re-import (consistently trimmed raw_id — F3/C1 closure)
            let raw_id = item.id.trim().to_string();
            let digest = if item.provenance.content_digest.is_empty() {
                sha256_hex_str(&item.content)
            } else {
                item.provenance.content_digest.clone()
            };
            let dup_key = (digest.clone(), item.provenance.source_id.clone());
            let exact_id_dup = !raw_id.is_empty()
                && self.engrams.get(&raw_id).is_some_and(|ex| {
                    ex.tenant_id == import_tenant
                        && ex.deleted_at.is_none()
                        && ex.provenance.content_digest == digest
                });
            let external_dup = req.format != MigrationFormat::HivePortableV1
                && existing_digest_keys.contains(&dup_key);
            if exact_id_dup || external_dup {
                job.skipped_duplicates += 1;
                if !raw_id.is_empty() {
                    job.id_mappings
                        .entry(raw_id.clone())
                        .or_insert_with(|| raw_id.clone());
                }
                continue;
            }
            if req.format != MigrationFormat::HivePortableV1 {
                existing_digest_keys.insert(dup_key);
            }

            let assigned_id = if !raw_id.is_empty() {
                complete_id_map.get(&raw_id).cloned().ok_or_else(|| {
                    HiveError::Security(format!(
                        "migration job '{job_id}' missing immutable destination binding for record #{idx} ('{raw_id}')"
                    ))
                })?
            } else {
                loop {
                    let cand = format!("mig-{}", uuid::Uuid::new_v4());
                    if !self.engrams.contains_key(&cand)
                        && !self.migration_reservations.contains_key(&cand)
                        && !batch_assigned_ids.contains(&cand)
                    {
                        break cand;
                    }
                }
            };
            // Fail-closed destination ownership & reservation verification BEFORE any write (B10):
            if let Some(occupant) = self.engrams.get(&assigned_id) {
                return Err(HiveError::InvalidTransition(format!(
                    "migration job '{job_id}' refused overwrite of occupied destination engram ID '{assigned_id}' (owner: '{}')",
                    occupant
                        .owner_migration_job_id
                        .as_deref()
                        .unwrap_or("non_migration")
                )));
            }
            if let Some(holder) = self.migration_reservations.get(&assigned_id) {
                if holder != &job_map_key && !(legacy_default_job && holder == &job_id) {
                    return Err(HiveError::InvalidTransition(format!(
                        "migration job '{job_id}' cannot claim destination engram ID '{assigned_id}' reserved by active job '{holder}'"
                    )));
                }
            }
            if !batch_assigned_ids.insert(assigned_id.clone()) {
                return Err(HiveError::InvalidTransition(format!(
                    "migration job '{job_id}' encountered duplicate conflicting destination engram ID '{assigned_id}' within the same batch"
                )));
            }
            if !raw_id.is_empty() {
                job.id_mappings.insert(raw_id, assigned_id.clone());
            }

            job.imported_count += 1;
            if req.dry_run {
                continue;
            }

            let vec = self.embedder.embed(&item.content);
            let abstract_form = match item.abstract_form.take() {
                Some(a) => {
                    if req.format == MigrationFormat::HivePortableV1 {
                        Some(a)
                    } else {
                        Some(self.sentry.scrub(&a).0)
                    }
                }
                None if privacy_tier != PrivacyTier::LocalOnly
                    && req.format != MigrationFormat::HivePortableV1 =>
                {
                    Some(self.sentry.scrub(&item.content).0)
                }
                None => None,
            };
            let sig = self.signer.sign(&format!("{assigned_id}:{}", item.content));
            let mut actor = EngramActor::new(
                assigned_id.clone(),
                self.node_id.clone(),
                item.kind,
                item.tier,
                privacy_tier,
                item.content,
                abstract_form,
                item.tags,
                item.importance,
                vec,
                sig,
            );
            actor.tier_locked = item.tier_locked;
            actor.privacy_tier = privacy_tier;
            actor.q_value = item.q_value;
            actor.access_count = item.access_count;
            actor.corroboration_count = item.corroboration_count;
            actor.tenant_id = import_tenant.clone();
            actor.ingested_by = ingested_by.map(str::to_string);
            actor.quarantined = item.quarantined;
            actor.is_active = item.is_active;
            actor.deleted_at = item.deleted_at;
            actor.superseded_by = item
                .superseded_by
                .map(|sup| complete_id_map.get(&sup).cloned().unwrap_or(sup));
            // Enforce tenant ownership on superseded_by (C-01)
            if let Some(ref sup_id) = actor.superseded_by {
                if let Some(target) = self.engrams.get(sup_id) {
                    if target.tenant_id != import_tenant {
                        return Err(HiveError::Security(format!(
                            "cross-tenant superseded_by reference '{sup_id}' rejected during migration import"
                        )));
                    }
                }
            }
            actor.created_at = item.created_at;
            actor.last_activated_at = item.last_activated_at;
            actor.last_tier_change_at = item.last_tier_change_at;
            actor.reinforcement_history = item.reinforcement_history;
            actor.tier_history = item.tier_history;
            actor.owner_migration_job_id = Some(job_id.clone());
            actor.provenance = item.provenance;
            actor.provenance.content_digest = digest;
            actor.provenance.enforce_canonical_verification_status();
            for pid in &mut actor.provenance.derived_from_ids {
                if let Some(mapped) = complete_id_map.get(pid) {
                    *pid = mapped.clone();
                }
            }
            // EXACT lossless edge restoration (B02) + strict cross-tenant edge blocking across ALL EdgeTypes (C-01)
            let mut restored_edges = Vec::with_capacity(item.edges.len());
            for mut ed in item.edges {
                if let Some(mapped) = complete_id_map.get(&ed.target_id) {
                    ed.target_id = mapped.clone();
                }
                if let Some(target) = self.engrams.get(&ed.target_id) {
                    if target.tenant_id != import_tenant {
                        return Err(HiveError::Security(format!(
                            "cross-tenant edge target '{}' rejected during migration import",
                            ed.target_id
                        )));
                    }
                }
                restored_edges.push(ed);
            }
            actor.edges = restored_edges;

            batch_imported_ids.push(assigned_id.clone());
            job.imported_engram_ids.push(assigned_id);
            pending_actors.push(actor);
        }

        let mut pending_contradictions: Vec<ContradictionResolution> = Vec::new();
        let completed = end_offset >= total_records;
        if !req.dry_run && completed {
            let batch_id_set: HashSet<&str> =
                batch_imported_ids.iter().map(|s| s.as_str()).collect();
            let belongs_to_import_tenant = |eid: &str| -> bool {
                batch_id_set.contains(eid)
                    || self
                        .engrams
                        .get(eid)
                        .is_some_and(|e| e.tenant_id == import_tenant)
            };
            for mut c in parsed.contradictions {
                if contradiction_contains_credential(&c)? {
                    job.rejected_secrets_or_revoked += 1;
                    lossy_mappings.push(MigrationLossyMapping {
                        source_ref: c.id.clone(),
                        field: "contradiction".into(),
                        reason: "refused contradiction containing credential/private-key material".into(),
                    });
                    continue;
                }
                // Always force imported contradiction into `import_tenant` (C3/C-01)
                c.tenant_id = import_tenant.clone();
                c.engram_a_id = complete_id_map
                    .get(&c.engram_a_id)
                    .cloned()
                    .unwrap_or(c.engram_a_id);
                c.engram_b_id = complete_id_map
                    .get(&c.engram_b_id)
                    .cloned()
                    .unwrap_or(c.engram_b_id);
                if let Some(ref w) = c.winning_engram_id {
                    c.winning_engram_id = Some(
                        complete_id_map
                            .get(w)
                            .cloned()
                            .unwrap_or_else(|| w.clone()),
                    );
                }
                if let Some(ref m) = c.merged_engram_id {
                    c.merged_engram_id = Some(
                        complete_id_map
                            .get(m)
                            .cloned()
                            .unwrap_or_else(|| m.clone()),
                    );
                }
                for h in &mut c.history {
                    if let Some(ref w) = h.winning_engram_id {
                        h.winning_engram_id = Some(
                            complete_id_map
                                .get(w)
                                .cloned()
                                .unwrap_or_else(|| w.clone()),
                        );
                    }
                    if let Some(ref m) = h.merged_engram_id {
                        h.merged_engram_id = Some(
                            complete_id_map
                                .get(m)
                                .cloned()
                                .unwrap_or_else(|| m.clone()),
                        );
                    }
                }
                let a_owned = belongs_to_import_tenant(&c.engram_a_id);
                let b_owned = belongs_to_import_tenant(&c.engram_b_id);
                let win_owned = c
                    .winning_engram_id
                    .as_deref()
                    .is_none_or(&belongs_to_import_tenant);
                let merged_owned = c
                    .merged_engram_id
                    .as_deref()
                    .is_none_or(&belongs_to_import_tenant);
                if !a_owned || !b_owned || !win_owned || !merged_owned {
                    let cross_tenant_ref = [&c.engram_a_id, &c.engram_b_id]
                        .into_iter()
                        .chain(c.winning_engram_id.iter())
                        .chain(c.merged_engram_id.iter())
                        .any(|eid| {
                            self.engrams
                                .get(eid)
                                .is_some_and(|e| e.tenant_id != import_tenant)
                        });
                    if cross_tenant_ref {
                        return Err(HiveError::Security(format!(
                            "cross-tenant contradiction reference rejected for conflict '{}'",
                            c.id
                        )));
                    }
                    continue;
                }
                if !self.contradictions.contains_key(&c.id) {
                    job.imported_contradiction_ids.push(c.id.clone());
                    job.contradiction_count += 1;
                    pending_contradictions.push(c);
                }
            }
        }

        job.updated_at = now_unix_secs();
        job.lossy_mappings.extend(lossy_mappings);
        job.status = if req.dry_run {
            "dry_run".into()
        } else if completed {
            "completed".into()
        } else {
            "in_progress".into()
        };

        if !req.dry_run {
            let reserve_for_tx: Vec<String> = if !is_resuming && !completed {
                new_job_reservations
            } else {
                Vec::new()
            };
            if let Some(store) = &self.store {
                let actor_refs: Vec<&EngramActor> = pending_actors.iter().collect();
                let contra_refs: Vec<&ContradictionResolution> =
                    pending_contradictions.iter().collect();
                store.persist_migration_batch_atomic(
                    &actor_refs,
                    &contra_refs,
                    &job,
                    &reserve_for_tx,
                    completed,
                )?;
            }
            for rid in reserve_for_tx {
                self.migration_reservations.insert(rid, job_map_key.clone());
            }
            for actor in pending_actors {
                let id = actor.id.clone();
                self.engrams.insert(id, actor.clone());
                self.sync_secondary_indexes_for(&actor, true);
            }
            for c in pending_contradictions {
                self.contradictions.insert(c.id.clone(), c);
            }
            if completed {
                self.migration_reservations.retain(|_, holder| {
                    holder != &job_map_key && !(legacy_default_job && holder == &job.job_id)
                });
            }
            self.migration_jobs.insert(job_map_key, job.clone());
            self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        }
        Ok(job)
    }

    pub fn rollback_migration_job(
        &mut self,
        job_id: &str,
        actor_name: &str,
    ) -> HiveResult<MigrationJobRecord> {
        self.rollback_migration_job_for_tenant(job_id, actor_name, None)
    }

    pub fn rollback_migration_job_for_tenant(
        &mut self,
        job_id: &str,
        actor_name: &str,
        tenant_id: Option<&str>,
    ) -> HiveResult<MigrationJobRecord> {
        let (job_map_key, mut job) = if let Some(tid) = tenant_id {
            let k = crate::store::migration_job_map_key(tid, job_id);
            let j = self
                .migration_jobs
                .get(&k)
                .cloned()
                .ok_or_else(|| HiveError::NotFound(format!("migration job '{job_id}' not found")))?;
            (k, j)
        } else {
            let def_key = crate::store::migration_job_map_key(
                crate::enterprise_types::DEFAULT_TENANT_ID,
                job_id,
            );
            if let Some(j) = self.migration_jobs.get(&def_key).cloned() {
                (def_key, j)
            } else if let Some((k, j)) = self
                .migration_jobs
                .iter()
                .find(|(_, v)| v.job_id == job_id)
                .map(|(k, v)| (k.clone(), v.clone()))
            {
                (k, j)
            } else {
                return Err(HiveError::NotFound(format!(
                    "migration job '{job_id}' not found"
                )));
            }
        };
        if job.status == "rolled_back" {
            return Err(HiveError::InvalidTransition(format!(
                "migration job '{job_id}' was already rolled back"
            )));
        }
        if job.status == "dry_run" {
            return Err(HiveError::InvalidTransition(format!(
                "migration job '{job_id}' was a dry run and cannot be rolled back"
            )));
        }

        // Fail-closed ownership verification BEFORE modifying or deleting any record (B10/N4):
        for eid in &job.imported_engram_ids {
            if let Some(existing) = self.engrams.get(eid) {
                if existing.tenant_id != job.tenant_id
                    || existing.owner_migration_job_id.as_deref() != Some(job_id)
                {
                    return Err(HiveError::Security(format!(
                        "refused migration rollback for job '{job_id}': engram '{eid}' is owned by '{}' rather than '{job_id}'",
                        existing
                            .owner_migration_job_id
                            .as_deref()
                            .unwrap_or("non_migration")
                    )));
                }
            }
        }

        let imported_set: HashSet<&str> =
            job.imported_engram_ids.iter().map(|s| s.as_str()).collect();
        let mut updated_survivors: Vec<EngramActor> = Vec::new();
        for (oid, other) in &self.engrams {
            if imported_set.contains(oid.as_str()) {
                continue;
            }
            let has_edge = other
                .edges
                .iter()
                .any(|e| imported_set.contains(e.target_id.as_str()));
            let has_sup = other
                .superseded_by
                .as_deref()
                .is_some_and(|s| imported_set.contains(s));
            if has_edge || has_sup {
                let mut cloned = other.clone();
                cloned
                    .edges
                    .retain(|e| !imported_set.contains(e.target_id.as_str()));
                if cloned
                    .superseded_by
                    .as_deref()
                    .is_some_and(|s| imported_set.contains(s))
                {
                    cloned.superseded_by = None;
                }
                updated_survivors.push(cloned);
            }
        }

        job.status = "rolled_back".into();
        job.updated_at = now_unix_secs();
        let audit = MemoryMutationAudit {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: job.updated_at,
            engram_id: job_id.to_string(),
            action: "migration_rollback".into(),
            actor: actor_name.to_string(),
            reason: format!(
                "rolled back {} imported memories and {} contradictions",
                job.imported_engram_ids.len(),
                job.imported_contradiction_ids.len()
            ),
            before_summary: None,
            after_summary: Some("rolled_back=true".into()),
        };

        if let Some(store) = &self.store {
            let survivor_refs: Vec<&EngramActor> = updated_survivors.iter().collect();
            store.rollback_migration_atomic(
                &job.imported_engram_ids,
                &survivor_refs,
                &job.imported_contradiction_ids,
                &job,
                &audit,
            )?;
        }

        for eid in &job.imported_engram_ids {
            self.engrams.remove(eid);
            self.hnsw.remove(eid);
            self.token_index.remove(eid);
            self.turbo_index.remove(eid);
        }
        for survivor in updated_survivors {
            let sid = survivor.id.clone();
            self.engrams.insert(sid, survivor);
        }
        for cid in &job.imported_contradiction_ids {
            self.contradictions.remove(cid);
        }
        let legacy_default = job.tenant_id == crate::enterprise_types::DEFAULT_TENANT_ID;
        self.migration_reservations
            .retain(|_, holder| holder != &job_map_key && !(legacy_default && holder == job_id));
        self.migration_jobs.insert(job_map_key, job.clone());
        self.mutation_audit.insert(0, audit);
        if self.mutation_audit.len() > 1024 {
            self.mutation_audit.truncate(1024);
        }
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(job)
    }

    pub fn list_migration_jobs(&self) -> Vec<MigrationJobRecord> {
        let mut jobs: Vec<MigrationJobRecord> = self.migration_jobs.values().cloned().collect();
        jobs.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        jobs
    }
}

fn increment_revision(rev: &str) -> String {
    if let Some(num_str) = rev.strip_prefix('v') {
        if let Ok(n) = num_str.parse::<u64>() {
            return format!("v{}", n + 1);
        }
    }
    format!("{rev}.1")
}

fn privacy_rank(p: PrivacyTier) -> u8 {
    match p {
        PrivacyTier::LocalOnly => 0,
        PrivacyTier::AbstractOnly => 1,
        PrivacyTier::FederatedSkill => 2,
    }
}

fn strictest_privacy(a: PrivacyTier, b: PrivacyTier) -> PrivacyTier {
    if privacy_rank(a) <= privacy_rank(b) {
        a
    } else {
        b
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{QueryPacket, FEATURE_DIM};

    #[test]
    fn p1_1_inspection_secondary_index_purge_and_restore_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!("hive-p1-1-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("p1_1.db");

        let mut node = HiveNode::open_persistent("p1-inspect-node", &db_path).unwrap();
        let e1 = node
            .ingest(IngestRequest {
                content: "Zirconium deployment protocol uses port 9443 on prod cluster".into(),
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["zirconium".into(), "deploy".into()],
                importance: 8,
                provenance: Some(ProvenanceInput {
                    source_id: Some("doc:runbook-zirconium".into()),
                    source_type: Some(SourceType::File),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: Some("docs/runbooks/zirconium.md#L42".into()),
                    author_agent: Some("ops-lead".into()),
                    derived_from_ids: Vec::new(),
                    is_inferred: false,
                }),
                ..Default::default()
            })
            .unwrap();
        let _e2 = node
            .ingest(IngestRequest {
                content: "Postgres read replicas use streaming replication".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::AbstractOnly,
                tags: vec!["postgres".into()],
                importance: 6,
                ..Default::default()
            })
            .unwrap();

        let page = node
            .query_engrams_page(&EngramQueryFilter {
                q: Some("zirconium".into()),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total_matching, 1);
        assert_eq!(page.items[0].id, e1.id);

        let detail = node.inspect_engram(&e1.id).unwrap();
        assert_eq!(detail.score_breakdown.contributions.len(), FEATURE_DIM);
        assert_eq!(detail.summary.provenance.source_id, "doc:runbook-zirconium");
        assert_eq!(
            detail.summary.provenance.verification_status,
            "recorded_origin_unverified_truth"
        );

        let (in_hnsw, in_tok, in_fts) = node.secondary_index_presence(&e1.id).unwrap();
        assert!(in_hnsw && in_tok && in_fts);

        // Soft-delete MUST purge HNSW, token index, FTS5, and recall!
        node.soft_delete_engram(&e1.id, "auditor", "superseded_runbook")
            .unwrap();
        let (in_hnsw_d, in_tok_d, in_fts_d) = node.secondary_index_presence(&e1.id).unwrap();
        assert!(
            !in_hnsw_d && !in_tok_d && !in_fts_d,
            "soft-deleted memory MUST NOT remain in ANY secondary index (hnsw={in_hnsw_d}, tok={in_tok_d}, fts={in_fts_d})"
        );
        let recall_del = node.local_auction(&QueryPacket::local("zirconium port 9443", "s1"));
        assert!(!recall_del.winners.iter().any(|w| w.engram_id == e1.id));
        let search_del = node
            .query_engrams_page(&EngramQueryFilter {
                q: Some("zirconium".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(search_del.total_matching, 0);

        // Reversible restore brings it back cleanly into all 3 secondary indexes
        node.restore_engram(&e1.id, "auditor", "restored_after_review")
            .unwrap();
        let (in_hnsw_r, in_tok_r, in_fts_r) = node.secondary_index_presence(&e1.id).unwrap();
        assert!(in_hnsw_r && in_tok_r && in_fts_r);
        let audit = node.load_mutation_audit(Some(&e1.id), 20).unwrap();
        assert!(audit.iter().any(|a| a.action == "soft_delete"));
        assert!(audit.iter().any(|a| a.action == "restore"));

        // Hard delete purges completely
        node.hard_delete_engram(&e1.id, "auditor", "permanent_removal")
            .unwrap();
        let (in_hnsw_h, in_tok_h, in_fts_h) = node.secondary_index_presence(&e1.id).unwrap();
        assert!(!in_hnsw_h && !in_tok_h && !in_fts_h);
        assert!(!node.engrams.contains_key(&e1.id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_2_contradiction_resolution_preserves_evidence_and_survives_restart_and_backup() {
        let dir = std::env::temp_dir().join(format!("hive-p1-2-{}", uuid::Uuid::new_v4()));
        let backup_dir = dir.join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();
        let db_path = dir.join("p1_2.db");

        let (cid, id_a, id_b, merged_id);
        {
            let mut node = HiveNode::open_persistent("p1-contra-node", &db_path).unwrap();
            let a = node
                .ingest(IngestRequest {
                    content: "Production cache backend must use Redis on port 6379".into(),
                    tier: MemoryTier::Long,
                    tags: vec!["cache".into(), "production".into()],
                    importance: 8,
                    ..Default::default()
                })
                .unwrap();
            let b = node
                .ingest(IngestRequest {
                    content: "Production cache backend must never use Redis; use Memcached on port 11211".into(),
                    tier: MemoryTier::Long,
                    tags: vec!["cache".into(), "production".into()],
                    importance: 8,
                    ..Default::default()
                })
                .unwrap();
            id_a = a.id.clone();
            id_b = b.id.clone();

            let found = node.scan_contradictions().unwrap();
            assert!(!found.is_empty(), "contradiction must be detected");
            cid = found[0].id.clone();

            let res1 = node
                .resolve_contradiction(
                    &cid,
                    ResolveContradictionRequest {
                        action: ContradictionResolutionAction::Supersede,
                        winning_engram_id: Some(id_b.clone()),
                        merged_content: None,
                        note: Some("ADR-44 migrated cache to Memcached".into()),
                        actor: Some("architect".into()),
                    },
                )
                .unwrap();
            assert_eq!(res1.status, ContradictionStatus::Superseded);
            assert!(node.engrams.contains_key(&id_a));
            assert_eq!(node.engrams[&id_a].superseded_by.as_deref(), Some(id_b.as_str()));

            let res_rev = node
                .resolve_contradiction(
                    &cid,
                    ResolveContradictionRequest {
                        action: ContradictionResolutionAction::Reverse,
                        winning_engram_id: None,
                        merged_content: None,
                        note: Some("re-evaluating cache architecture".into()),
                        actor: Some("architect".into()),
                    },
                )
                .unwrap();
            assert_eq!(res_rev.status, ContradictionStatus::Open);
            assert!(node.engrams[&id_a].superseded_by.is_none());

            let res_merge = node
                .resolve_contradiction(
                    &cid,
                    ResolveContradictionRequest {
                        action: ContradictionResolutionAction::Merge,
                        winning_engram_id: None,
                        merged_content: Some(
                            "Production cache uses Memcached on port 11211 for sessions and Redis 6379 only for pubsub".into(),
                        ),
                        note: Some("combined architecture decision".into()),
                        actor: Some("architect".into()),
                    },
                )
                .unwrap();
            assert_eq!(res_merge.status, ContradictionStatus::Merged);
            merged_id = res_merge.merged_engram_id.clone().unwrap();
            assert!(node.engrams.contains_key(&id_a));
            assert!(node.engrams.contains_key(&id_b));
            assert_eq!(
                node.engrams[&merged_id].provenance.derived_from_ids.len(),
                2
            );

            let bk =
                crate::backup::create_verified_backup_from_node(&node, &backup_dir, true).unwrap();
            assert!(bk.verification.passed);

            let reloaded = HiveNode::open_persistent("p1-contra-node", &db_path).unwrap();
            assert_eq!(reloaded.contradictions[&cid].status, ContradictionStatus::Merged);
            assert_eq!(reloaded.contradictions[&cid].history.len(), 3);

            let restored_db = dir.join("restored.db");
            let restored_key = dir.join("restored.ed25519.key");
            let rep = crate::backup::restore_backup(
                &bk.snapshot_dir,
                &restored_db,
                Some(&restored_key),
                true,
            )
            .unwrap();
            assert!(rep.restored_engram_count >= 3);
            let after_restore =
                HiveNode::open_persistent("p1-contra-node", &restored_db).unwrap();
            assert_eq!(
                after_restore.contradictions[&cid].status,
                ContradictionStatus::Merged
            );
            assert_eq!(
                after_restore.contradictions[&cid]
                    .merged_engram_id
                    .as_deref(),
                Some(merged_id.as_str())
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_3_transitive_source_revocation_purges_primary_derived_indexes_and_exports() {
        let dir = std::env::temp_dir().join(format!("hive-p1-3-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("p1_3.db");

        let mut node = HiveNode::open_persistent("p1-prov-node", &db_path).unwrap();
        let root = node
            .ingest(IngestRequest {
                content: "Confidential cobalt-991 specification from vendor NDA".into(),
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::AbstractOnly,
                tags: vec!["cobalt991".into()],
                provenance: Some(ProvenanceInput {
                    source_id: Some("nda:vendor-cobalt-2026".into()),
                    source_type: Some(SourceType::File),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: Some("nda/cobalt.pdf#p3".into()),
                    author_agent: Some("legal".into()),
                    derived_from_ids: Vec::new(),
                    is_inferred: false,
                }),
                ..Default::default()
            })
            .unwrap();

        let derived = node
            .ingest(IngestRequest {
                content: "Summary derived from cobalt-991 NDA specifying thermal tolerance".into(),
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::AbstractOnly,
                tags: vec!["cobalt991".into(), "summary".into()],
                provenance: Some(ProvenanceInput {
                    source_id: Some("agent:summarizer".into()),
                    source_type: Some(SourceType::Derived),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: None,
                    author_agent: Some("summarizer".into()),
                    derived_from_ids: vec![root.id.clone()],
                    is_inferred: true,
                }),
                ..Default::default()
            })
            .unwrap();

        let chain = node.get_provenance_chain(&derived.id).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].engram_id, derived.id);
        assert_eq!(chain[1].engram_id, root.id);

        let rev = node
            .revoke_source("nda:vendor-cobalt-2026", "nda_expired", "compliance-officer")
            .unwrap();
        assert_eq!(rev.affected_engram_ids, vec![root.id.clone()]);
        assert_eq!(rev.derived_engram_ids, vec![derived.id.clone()]);

        for eid in [&root.id, &derived.id] {
            let (h, t, f) = node.secondary_index_presence(eid).unwrap();
            assert!(!h && !t && !f, "revoked engram {eid} leaked into secondary index");
            assert!(node.engrams[eid].provenance.revoked);
            assert!(!node.engrams[eid].content.contains("cobalt-991"));
        }
        let recall = node.local_auction(&QueryPacket::local("cobalt-991 thermal tolerance", "s1"));
        assert!(recall.winners.is_empty());
        let export = node.export_migration(MigrationFormat::HivePortableV1).unwrap();
        assert!(!export.payload.contains("cobalt-991"));
        assert!(!export.payload.contains(&root.id));
        assert!(!export.payload.contains(&derived.id));

        let re_ingest = node.ingest(IngestRequest {
            content: "Attempt to re-ingest cobalt-991".into(),
            provenance: Some(ProvenanceInput {
                source_id: Some("nda:vendor-cobalt-2026".into()),
                source_type: Some(SourceType::File),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(re_ingest.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_4_matched_task_roi_deducts_operating_costs_and_exports_csv() {
        let mut node = HiveNode::new_in_memory("p1-roi-node");
        for i in 0..3usize {
            let wf = match i {
                0 => "incident_remediation",
                1 => "architecture_continuity",
                _ => "cross_session_debugging",
            };
            node.record_usage_telemetry(UsageTelemetryRecord {
                id: format!("base-{i}"),
                timestamp: 1_765_000_000 + i as i64,
                workflow: wf.into(),
                task_id: format!("t-{i}"),
                arm: "no_memory".into(),
                input_tokens: 18_000,
                cached_input_tokens: 0,
                output_tokens: 1_200,
                embedding_tokens: 0,
                hive_ops: 0,
                retries: 1,
                latency_ms: 4200.0,
                task_succeeded: true,
                llm_cost_usd: 0.0,
                hive_operating_cost_usd: 0.0,
                total_cost_usd: 0.0,
                tenant_id: "default".into(),
            })
            .unwrap();
            node.record_usage_telemetry(UsageTelemetryRecord {
                id: format!("hive-{i}"),
                timestamp: 1_765_000_000 + i as i64,
                workflow: wf.into(),
                task_id: format!("t-{i}"),
                arm: "hive_mind".into(),
                input_tokens: 5_200,
                cached_input_tokens: 1_000,
                output_tokens: 750,
                embedding_tokens: 300,
                hive_ops: 6,
                retries: 0,
                latency_ms: 1950.0,
                task_succeeded: true,
                llm_cost_usd: 0.0,
                hive_operating_cost_usd: 0.0005,
                total_cost_usd: 0.0,
                tenant_id: "default".into(),
            })
            .unwrap();
        }
        let rep = node.compute_roi_summary(None);
        assert_eq!(rep.workflows.len(), 3);
        assert!(rep.overall_hive_mind.hive_operating_cost_usd > 0.0);
        assert!(rep.overall_net_savings_usd < rep.overall_gross_savings_usd);
        assert!(rep.overall_net_cost_reduction_pct >= 20.0);
        assert!(rep.overall_quality_delta_pp >= -2.0);
        let csv = node.export_roi_csv(None);
        assert!(csv.contains("# effective_date="));
        assert!(csv.contains("incident_remediation"));
    }

    #[test]
    fn p1_5_ten_thousand_memory_round_trip_and_three_external_ecosystems_pass() {
        let dir = std::env::temp_dir().join(format!("hive-p1-5-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("src.db");
        let dst_db = dir.join("dst.db");

        const ROUND_TRIP_COUNT: usize = if cfg!(debug_assertions) { 1_000 } else { 10_000 };
        const FIRST_CHUNK: usize = ROUND_TRIP_COUNT * 4 / 10;

        let mut src = HiveNode::open_persistent("mig-src", &src_db).unwrap();
        let mut expected_ids = Vec::with_capacity(ROUND_TRIP_COUNT);
        for i in 0..ROUND_TRIP_COUNT {
            let tier = match i % 4 {
                0 => MemoryTier::Perm,
                1 => MemoryTier::Long,
                2 => MemoryTier::Medium,
                _ => MemoryTier::Short,
            };
            let priv_t = match i % 3 {
                0 => PrivacyTier::LocalOnly,
                1 => PrivacyTier::AbstractOnly,
                _ => PrivacyTier::FederatedSkill,
            };
            let id = src.ingest_fast_bulk(IngestRequest {
                content: format!(
                    "Service alpha-{} uses deterministic shard {} with retention policy {} days",
                    i,
                    i % 32,
                    30 + (i % 60)
                ),
                kind: MemoryKind::Fact,
                tier,
                privacy_tier: priv_t,
                tags: vec![format!("shard:{}", i % 32), "migration-test".into()],
                importance: ((i % 9) + 1) as u8,
                provenance: Some(ProvenanceInput {
                    source_id: Some(format!("repo:service-{}", i % 50)),
                    source_type: Some(SourceType::File),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: Some(format!("docs/svc-{}.md#L{}", i % 50, (i % 100) + 1)),
                    author_agent: Some("architect".into()),
                    derived_from_ids: Vec::new(),
                    is_inferred: false,
                }),
                ..Default::default()
            })
            .unwrap();
            expected_ids.push(id);
        }
        // Secret-bearing memory MUST be refused on export!
        src.ingest_fast_bulk(IngestRequest {
            content: "Production OpenAI token sk-proj-1234567890abcdefghijklmnop do not share".into(),
            ..Default::default()
        })
        .unwrap();
        src.link_engrams(&expected_ids[0], &expected_ids[1], EdgeType::Associates, 0.85)
            .unwrap();

        let export = src.export_migration(MigrationFormat::HivePortableV1).unwrap();
        assert_eq!(export.exported_count, ROUND_TRIP_COUNT);
        assert_eq!(export.excluded_revoked_or_deleted, 1);
        assert!(export.credentials_excluded);
        assert!(!export.payload.contains("sk-proj-1234567890"));
        assert!(!export.payload.contains("BEGIN PRIVATE KEY"));

        let mut dst = HiveNode::open_persistent("mig-dst", &dst_db).unwrap();
        let dry = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: true,
                max_privacy_tier: None,
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(dry.imported_count, ROUND_TRIP_COUNT);
        assert_eq!(dst.engrams.len(), 0);

        // Resumable chunked import: first 40% then remaining 60%!
        let part1 = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-10k".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(FIRST_CHUNK),
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(part1.status, "in_progress");
        assert_eq!(part1.imported_count, FIRST_CHUNK);

        let part2 = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-10k".into()),
                resume_offset: None,
                max_items_per_batch: Some(ROUND_TRIP_COUNT),
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(part2.status, "completed");
        assert_eq!(part2.imported_count, ROUND_TRIP_COUNT);
        assert_eq!(dst.engrams.len(), ROUND_TRIP_COUNT);

        // 100% required-field parity across all memories!
        for eid in &expected_ids {
            let orig = &src.engrams[eid];
            let copy = dst.engrams.get(eid).expect("imported id preserved");
            assert_eq!(copy.content, orig.content);
            assert_eq!(copy.kind, orig.kind);
            assert_eq!(copy.tier, orig.tier);
            assert_eq!(copy.privacy_tier, orig.privacy_tier);
            assert_eq!(copy.created_at, orig.created_at);
            assert_eq!(copy.provenance.source_id, orig.provenance.source_id);
            assert_eq!(copy.provenance.content_digest, orig.provenance.content_digest);
            assert_eq!(copy.edges.len(), orig.edges.len());
        }

        // Idempotent re-import creates ZERO duplicates!
        let reimport = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(reimport.imported_count, 0);
        assert_eq!(reimport.skipped_duplicates, ROUND_TRIP_COUNT);
        assert_eq!(dst.engrams.len(), ROUND_TRIP_COUNT);

        // 3 external ecosystems (ClaudeCode, CursorRules, Mem0Jsonl) + privacy non-widening + rollback!
        let claude_job = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::ClaudeCode,
                payload: "## Architecture\n- Always run cargo test before opening a PR\n\n## Secrets\n- Secret key sk-leak1234567890abcdef123456".into(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::LocalOnly),
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(claude_job.imported_count, 1);
        assert_eq!(claude_job.rejected_secrets_or_revoked, 1);

        let cursor_job = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::CursorRules,
                payload: "---\ndescription: Rust standards\nalwaysApply: true\nprivacy_tier: federated_skill\n---\nPrefer explicit error types over unwrap in production code".into(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::LocalOnly),
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(cursor_job.imported_count, 1);
        assert_eq!(cursor_job.privacy_widening_blocked, 1);

        let mem0_job = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: "{\"id\":\"m0-1\",\"memory\":\"Deployments target us-west-2 primary cluster\",\"categories\":[\"infra\"],\"created_at\":1760000100}".into(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::LocalOnly),
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(mem0_job.imported_count, 1);
        assert_eq!(dst.engrams["m0-1"].privacy_tier, PrivacyTier::LocalOnly);

        let rb = dst.rollback_migration_job(&mem0_job.job_id, "migrator").unwrap();
        assert_eq!(rb.status, "rolled_back");
        assert!(!dst.engrams.contains_key("m0-1"));
        let (h, t, f) = dst.secondary_index_presence("m0-1").unwrap();
        assert!(!h && !t && !f);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v121_hard_delete_rolls_back_atomically_on_persistence_fault() {
        let dir = std::env::temp_dir().join(format!("hive-v121-hd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("node.db");

        let mut node = HiveNode::open_persistent("hd-fault", &db_path).unwrap();
        let a = node
            .ingest(IngestRequest {
                content: "Parent service depends on Redis cache cluster".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["cache".into()],
                importance: 7,
                ..Default::default()
            })
            .unwrap();
        let b = node
            .ingest(IngestRequest {
                content: "Redis cache cluster runs on port 6379".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["cache".into()],
                importance: 7,
                ..Default::default()
            })
            .unwrap();
        node.link_engrams(&a.id, &b.id, EdgeType::Causes, 0.9).unwrap();
        let detail = node.inspect_engram(&a.id).unwrap();
        assert_eq!(detail.score_breakdown.score_context, "hypothetical_self_match");

        // Inject a SQLite persistence fault on neighbor update during hard delete (B11)
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_engram_update BEFORE UPDATE ON engrams
                 BEGIN SELECT RAISE(ABORT, 'injected_neighbor_persist_fault'); END;",
            )
            .unwrap();

        let err = node.hard_delete_engram(&b.id, "tester", "fault test");
        assert!(err.is_err(), "hard_delete must propagate neighbor persistence failure");
        // Zero RAM/SQLite divergence: B must still exist and A must still keep its edge to B!
        assert!(node.engrams.contains_key(&b.id));
        assert!(node.engrams[&a.id].edges.iter().any(|e| e.target_id == b.id));
        let (h, t, f) = node.secondary_index_presence(&b.id).unwrap();
        assert!(h && t && f);

        raw_conn.execute_batch("DROP TRIGGER fail_engram_update;").unwrap();
        drop(raw_conn);

        node.hard_delete_engram(&b.id, "tester", "clean delete").unwrap();
        assert!(!node.engrams.contains_key(&b.id));
        assert!(node.engrams[&a.id].edges.iter().all(|e| e.target_id != b.id));
        let (h2, t2, f2) = node.secondary_index_presence(&b.id).unwrap();
        assert!(!h2 && !t2 && !f2);

        // True cold restart verification via Weak::strong_count == 0
        let arc_node = std::sync::Arc::new(node);
        let weak_node = std::sync::Arc::downgrade(&arc_node);
        drop(arc_node);
        assert_eq!(weak_node.strong_count(), 0);

        let reopened = HiveNode::open_persistent("hd-fault", &db_path).unwrap();
        assert!(!reopened.engrams.contains_key(&b.id));
        assert!(reopened.engrams[&a.id].edges.iter().all(|e| e.target_id != b.id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v121_contradiction_ownership_aware_reversal_and_fault_atomicity() {
        let dir = std::env::temp_dir().join(format!("hive-v121-ctr-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("node.db");

        let mut node = HiveNode::open_persistent("ctr-node", &db_path).unwrap();
        let a = node
            .ingest(IngestRequest {
                content: "Database pool max_connections = 50 for checkout service".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["db".into(), "checkout".into()],
                importance: 8,
                ..Default::default()
            })
            .unwrap();
        let b = node
            .ingest(IngestRequest {
                content: "Database pool max_connections = 200 for checkout service".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["db".into(), "checkout".into()],
                importance: 8,
                ..Default::default()
            })
            .unwrap();
        let c = node
            .ingest(IngestRequest {
                content: "Database pool max_connections = 350 for checkout service".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["db".into(), "checkout".into()],
                importance: 8,
                ..Default::default()
            })
            .unwrap();
        node.scan_contradictions().unwrap();

        let cid_ab = node
            .contradictions
            .values()
            .find(|r| {
                (r.engram_a_id == a.id && r.engram_b_id == b.id)
                    || (r.engram_a_id == b.id && r.engram_b_id == a.id)
            })
            .unwrap()
            .id
            .clone();
        let cid_ac = node
            .contradictions
            .values()
            .find(|r| {
                (r.engram_a_id == a.id && r.engram_b_id == c.id)
                    || (r.engram_a_id == c.id && r.engram_b_id == a.id)
            })
            .unwrap()
            .id
            .clone();

        // 1. Supersede (A, B) with winner B -> A.superseded_by = Some(B)
        node.resolve_contradiction(
            &cid_ab,
            ResolveContradictionRequest {
                action: ContradictionResolutionAction::Supersede,
                winning_engram_id: Some(b.id.clone()),
                merged_content: None,
                note: Some("B supersedes A".into()),
                actor: Some("op".into()),
            },
        )
        .unwrap();
        assert_eq!(node.engrams[&a.id].superseded_by.as_deref(), Some(b.id.as_str()));

        // 2. Merge (A, C) into M -> A.superseded_by = Some(M), C.superseded_by = Some(M)
        let merged = node
            .resolve_contradiction(
                &cid_ac,
                ResolveContradictionRequest {
                    action: ContradictionResolutionAction::Merge,
                    winning_engram_id: None,
                    merged_content: Some("Checkout DB pool max_connections = 350 with surge headroom".into()),
                    note: Some("merge A and C".into()),
                    actor: Some("op".into()),
                },
            )
            .unwrap();
        let merged_id = merged.merged_engram_id.clone().unwrap();
        assert_eq!(node.engrams[&a.id].superseded_by.as_deref(), Some(merged_id.as_str()));

        // 3. Reverse (A, B): MUST NOT disturb (A, C)'s winner/supersession on shared parent A (B07)!
        node.resolve_contradiction(
            &cid_ab,
            ResolveContradictionRequest {
                action: ContradictionResolutionAction::Reverse,
                winning_engram_id: None,
                merged_content: None,
                note: Some("reverse AB only".into()),
                actor: Some("op".into()),
            },
        )
        .unwrap();
        assert_eq!(node.contradictions[&cid_ab].status, ContradictionStatus::Open);
        assert_eq!(node.contradictions[&cid_ac].status, ContradictionStatus::Merged);
        assert_eq!(
            node.engrams[&a.id].superseded_by.as_deref(),
            Some(merged_id.as_str()),
            "reversing unrelated (A,B) MUST NOT clear (A,C)'s supersession on shared parent A"
        );
        assert!(node.engrams[&merged_id].is_active && node.engrams[&merged_id].deleted_at.is_none());

        // 4. Controlled persistence failure while reversing (A, C) MUST fail atomically (B08)!
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_merge_reverse BEFORE UPDATE ON engrams
                 BEGIN SELECT RAISE(ABORT, 'injected_reverse_fault'); END;",
            )
            .unwrap();
        let rev_err = node.resolve_contradiction(
            &cid_ac,
            ResolveContradictionRequest {
                action: ContradictionResolutionAction::Reverse,
                winning_engram_id: None,
                merged_content: None,
                note: Some("should fail atomically".into()),
                actor: Some("op".into()),
            },
        );
        assert!(rev_err.is_err(), "reversal MUST propagate merged-actor cleanup persistence error");
        assert_eq!(node.contradictions[&cid_ac].status, ContradictionStatus::Merged);
        assert!(node.engrams[&merged_id].deleted_at.is_none());
        assert_eq!(node.engrams[&a.id].superseded_by.as_deref(), Some(merged_id.as_str()));

        raw_conn.execute_batch("DROP TRIGGER fail_merge_reverse;").unwrap();
        drop(raw_conn);

        // 5. Clean reversal succeeds atomically, soft-deleting M and clearing A/C
        node.resolve_contradiction(
            &cid_ac,
            ResolveContradictionRequest {
                action: ContradictionResolutionAction::Reverse,
                winning_engram_id: None,
                merged_content: None,
                note: Some("clean reverse AC".into()),
                actor: Some("op".into()),
            },
        )
        .unwrap();
        assert_eq!(node.contradictions[&cid_ac].status, ContradictionStatus::Open);
        assert!(node.engrams[&merged_id].deleted_at.is_some());
        assert!(node.engrams[&a.id].superseded_by.is_none());
        let (mh, mt, mf) = node.secondary_index_presence(&merged_id).unwrap();
        assert!(!mh && !mt && !mf);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v121_provenance_canonical_trust_shared_import_admission_and_crash_recovery() {
        let dir = std::env::temp_dir().join(format!("hive-v121-prov-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("node.db");

        let mut node = HiveNode::open_persistent("prov-node", &db_path).unwrap();
        // 3-generation lineage: S -> M1 -> M2 -> M3
        let m1 = node
            .ingest(IngestRequest {
                content: "Primary claim from compromised vendor briefing ALPHA_991".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["vendor".into()],
                importance: 8,
                provenance: Some(ProvenanceInput {
                    source_id: Some("src:compromised-v1".into()),
                    source_type: Some(SourceType::File),
                    source_uri: Some("file:///private/briefing.pdf".into()),
                    location: Some("page 4".into()),
                    author_agent: Some("agent-a".into()),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();
        let m2 = node
            .ingest(IngestRequest {
                content: "Gen-2 synthesis derived from briefing ALPHA_991".into(),
                kind: MemoryKind::Insight,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["synthesis".into()],
                importance: 8,
                provenance: Some(ProvenanceInput {
                    source_id: Some("src:gen2".into()),
                    source_type: Some(SourceType::Derived),
                    derived_from_ids: vec![m1.id.clone()],
                    is_inferred: true,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();
        let m3 = node
            .ingest(IngestRequest {
                content: "Gen-3 runbook derived from gen-2 synthesis ALPHA_991".into(),
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["runbook".into()],
                importance: 9,
                provenance: Some(ProvenanceInput {
                    source_id: Some("src:gen3".into()),
                    source_type: Some(SourceType::Derived),
                    derived_from_ids: vec![m2.id.clone()],
                    is_inferred: true,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();

        // Export clean bundle BEFORE revocation so we can test re-import rejection of revoked lineage!
        let pre_revoke_export = node.export_migration(MigrationFormat::HivePortableV1).unwrap();

        // Forged stronger verification_status inside portable bundle MUST fail closed (B06)!
        let mut forged_bundle: crate::types::PortableBundleV1 =
            serde_json::from_str(&pre_revoke_export.payload).unwrap();
        forged_bundle.engrams[0].provenance.verification_status =
            "cryptographically_verified_truth".to_string();
        forged_bundle.bundle_sha256 = crate::migrate::compute_portable_bundle_sha256(
            &forged_bundle.engrams,
            &forged_bundle.contradictions,
        )
        .unwrap();
        let forged_payload = serde_json::to_string(&forged_bundle).unwrap();
        let forged_res = node.import_migration(MigrationImportRequest {
            format: MigrationFormat::HivePortableV1,
            payload: forged_payload,
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: None,
            resume_offset: None,
            max_items_per_batch: None,
            actor: Some("attacker".into()),
            tenant_id: None,
        });
        assert!(
            forged_res.is_err(),
            "forged non-canonical verification_status MUST be rejected fail-closed"
        );

        // Atomically revoke primary source -> purges M1, M2, and M3!
        let rev = node
            .revoke_source("src:compromised-v1", "retracted vendor advisory", "secops")
            .unwrap();
        assert_eq!(rev.affected_engram_ids, vec![m1.id.clone()]);
        assert_eq!(rev.derived_engram_ids.len(), 2);

        // Attempt to re-import M3 via portable migration under a fresh node ID -> BLOCKED by shared lineage policy (B05)!
        let mut reimport_bundle: crate::types::PortableBundleV1 =
            serde_json::from_str(&pre_revoke_export.payload).unwrap();
        reimport_bundle.engrams.retain(|e| e.id == m3.id);
        reimport_bundle.engrams[0].id = "fresh-m3-reimport".into();
        reimport_bundle.record_count = 1;
        reimport_bundle.bundle_sha256 = crate::migrate::compute_portable_bundle_sha256(
            &reimport_bundle.engrams,
            &reimport_bundle.contradictions,
        )
        .unwrap();
        let reimport_job = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: serde_json::to_string(&reimport_bundle).unwrap(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(reimport_job.imported_count, 0);
        assert_eq!(reimport_job.rejected_secrets_or_revoked, 1);
        assert!(!node.engrams.contains_key("fresh-m3-reimport"));

        // Direct inspection of revoked M3 must expose ZERO original content or URI/path
        let insp_m3 = node.inspect_engram(&m3.id).unwrap();
        assert!(!insp_m3.summary.content.contains("ALPHA_991"));
        assert_eq!(insp_m3.summary.provenance.verification_status, "revoked");
        assert!(insp_m3.summary.provenance.location.is_none());

        // Simulate interrupted crash where a 4th descendant exists unredacted in SQLite while revoked_sources exists
        let mut orphan_m4 = m3.clone();
        orphan_m4.id = "interrupted-m4".into();
        orphan_m4.content = "Interrupted descendant ALPHA_991".into();
        orphan_m4.is_active = true;
        orphan_m4.provenance.revoked = false;
        orphan_m4.provenance.verification_status = "recorded_origin_unverified_truth".into();
        orphan_m4.provenance.derived_from_ids = vec![m3.id.clone()];
        node.store_ref().unwrap().upsert_engram(&orphan_m4).unwrap();

        // True cold restart (Weak::strong_count == 0) MUST heal interrupted-m4 cleanly!
        let arc_node = std::sync::Arc::new(node);
        let weak_node = std::sync::Arc::downgrade(&arc_node);
        drop(arc_node);
        assert_eq!(weak_node.strong_count(), 0);

        let recovered = HiveNode::open_persistent("prov-node", &db_path).unwrap();
        assert!(recovered.engrams["interrupted-m4"].provenance.revoked);
        assert!(!recovered.engrams["interrupted-m4"].is_active);
        assert!(!recovered.engrams["interrupted-m4"].content.contains("ALPHA_991"));
        for id in [&m1.id, &m2.id, &m3.id, &"interrupted-m4".to_string()] {
            let (h, t, f) = recovered.secondary_index_presence(id).unwrap();
            assert!(!h && !t && !f, "revoked {id} leaked into secondary index after cold restart");
        }
        let exp = recovered.export_migration(MigrationFormat::HivePortableV1).unwrap();
        assert!(!exp.payload.contains("ALPHA_991"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v121_lossless_edges_weak_timestamps_canaries_bound_resume_and_full_rollback() {
        let dir = std::env::temp_dir().join(format!("hive-v121-mig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("src.db");
        let dst_db = dir.join("dst.db");

        let mut src = HiveNode::open_persistent("mig-src", &src_db).unwrap();
        let e1 = src
            .ingest(IngestRequest {
                content: "Chunk-1 source node with weak historical edge".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::FederatedSkill,
                tags: vec!["graph".into()],
                importance: 8,
                ..Default::default()
            })
            .unwrap();
        let e2 = src
            .ingest(IngestRequest {
                content: "Chunk-2 forward target node".into(),
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::AbstractOnly,
                tags: vec!["graph".into()],
                importance: 9,
                ..Default::default()
            })
            .unwrap();
        // Inject exact historical timestamp + weak edge (< 0.08 prune threshold) + multiple edge types!
        let historical_ts = 1_700_000_123_i64;
        let a1_snap = {
            let a1 = src.engrams.get_mut(&e1.id).unwrap();
            a1.edges = vec![
                EngramEdge {
                    target_id: e2.id.clone(),
                    edge_type: EdgeType::Associates,
                    weight: 0.03, // Below normal 0.08 pruning threshold!
                    updated_at: historical_ts,
                    valid_from: None,
                    valid_to: None,
                    recorded_at: historical_ts,
                    invalidated_at: None,
                },
                EngramEdge {
                    target_id: e2.id.clone(),
                    edge_type: EdgeType::Causes,
                    weight: 0.77,
                    updated_at: historical_ts + 55,
                    valid_from: None,
                    valid_to: None,
                    recorded_at: historical_ts + 55,
                    invalidated_at: None,
                },
            ];
            a1.clone()
        };
        src.store_ref().unwrap().upsert_engram(&a1_snap).unwrap();
        // Plant synthetic credential canaries across EVERY transferable field (B04)!
        let canaries = [
            ("canary-content", "api key sk-canaryContent0123456789abcdef", None, vec!["t".into()], None, None, "agent"),
            ("canary-abs", "clean text", Some("abs Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9Canary"), vec!["t".into()], None, None, "agent"),
            ("canary-tag", "clean text 2", None, vec!["ghp_CanaryTagToken0123456789abcdef".into()], None, None, "agent"),
            ("canary-uri", "clean text 3", None, vec!["t".into()], Some("https://x?k=AKIA1234567890ABCDEF"), None, "agent"),
            ("canary-loc", "clean text 4", None, vec!["t".into()], None, Some("api_secret=canaryLocSecret999"), "agent"),
            ("canary-author", "clean text 5", None, vec!["t".into()], None, None, "ed25519_secret_key_canary"),
        ];
        for (sid, content, abs, tags, uri, loc, author) in canaries {
            let ingested = src
                .ingest(IngestRequest {
                    content: content.into(),
                    abstract_form: None,
                    kind: MemoryKind::Fact,
                    tier: MemoryTier::Long,
                    privacy_tier: PrivacyTier::LocalOnly,
                    tags,
                    importance: 5,
                    provenance: Some(ProvenanceInput {
                        source_id: Some(sid.into()),
                        source_type: Some(SourceType::Manual),
                        source_uri: uri.map(str::to_string),
                        location: loc.map(str::to_string),
                        author_agent: Some(author.into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .unwrap();
            if let Some(raw_abs) = abs {
                let updated = {
                    let a = src.engrams.get_mut(&ingested.id).unwrap();
                    a.abstract_form = Some(raw_abs.to_string());
                    a.clone()
                };
                src.store_ref().unwrap().upsert_engram(&updated).unwrap();
            }
        }

        let exported = src.export_migration(MigrationFormat::HivePortableV1).unwrap();
        assert_eq!(exported.exported_count, 2);
        assert_eq!(exported.excluded_revoked_or_deleted, 6);
        for needle in [
            "sk-canaryContent",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9Canary",
            "ghp_CanaryTagToken",
            "AKIA1234567890ABCDEF",
            "canaryLocSecret999",
            "ed25519_secret_key_canary",
        ] {
            assert!(
                !exported.payload.contains(needle),
                "credential canary '{needle}' leaked into serialized export payload!"
            );
        }

        // Pre-populate destination with a colliding ID (e2.id) having DIFFERENT content to test collision remapping!
        let mut dst = HiveNode::open_persistent("mig-dst", &dst_db).unwrap();
        let mut colliding = dst
            .ingest(IngestRequest {
                content: "Pre-existing unrelated memory on destination".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["existing".into()],
                importance: 7,
                ..Default::default()
            })
            .unwrap();
        let old_col_id = colliding.id.clone();
        dst.engrams.remove(&old_col_id);
        dst.store_ref().unwrap().delete_engram_hard(&old_col_id).unwrap();
        colliding.id = e2.id.clone();
        dst.store_ref().unwrap().upsert_engram(&colliding).unwrap();
        dst.engrams.insert(colliding.id.clone(), colliding.clone());
        dst.sync_secondary_indexes_for(&colliding, true);

        // Chunk 1 (1 record) -> forward reference e1 -> remapped(e2) MUST resolve across chunk boundary!
        let j1 = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: exported.payload.clone(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::AbstractOnly),
                resume_job_id: None,
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(j1.status, "in_progress");

        // Resuming with a tampered payload MUST fail closed (B10)!
        let tampered_resume = dst.import_migration(MigrationImportRequest {
            format: MigrationFormat::HivePortableV1,
            payload: exported.payload.replace("Chunk-1", "Tampered-1"),
            dry_run: false,
            max_privacy_tier: Some(PrivacyTier::AbstractOnly),
            resume_job_id: Some(j1.job_id.clone()),
            resume_offset: Some(1),
            max_items_per_batch: Some(1),
            actor: Some("migrator".into()),
            tenant_id: None,
        });
        assert!(tampered_resume.is_err(), "resuming with mismatched payload SHA-256 must fail");

        // Valid Chunk 2 resume completes cleanly!
        let j2 = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: exported.payload.clone(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::AbstractOnly),
                resume_job_id: Some(j1.job_id.clone()),
                resume_offset: Some(1),
                max_items_per_batch: Some(1),
                actor: Some("migrator".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(j2.status, "completed");
        assert_eq!(j2.imported_count, 2);
        assert_eq!(j2.privacy_widening_blocked, 1); // FederatedSkill clamped down to AbstractOnly!

        let mapped_e1 = j2.id_mappings.get(&e1.id).unwrap();
        let mapped_e2 = j2.id_mappings.get(&e2.id).unwrap();
        assert_ne!(mapped_e2, &e2.id, "colliding ID with different content must be remapped");
        assert_eq!(dst.engrams[mapped_e1].privacy_tier, PrivacyTier::AbstractOnly);
        // Verify EXACT canonical edge equality (weak weight 0.03 + historical timestamps + remapped target)!
        let restored_edges = &dst.engrams[mapped_e1].edges;
        assert_eq!(restored_edges.len(), 2);
        assert_eq!(restored_edges[0].target_id, *mapped_e2);
        assert_eq!(restored_edges[0].edge_type, EdgeType::Associates);
        assert!((restored_edges[0].weight - 0.03).abs() < 1e-6);
        assert_eq!(restored_edges[0].updated_at, historical_ts);
        assert_eq!(restored_edges[1].target_id, *mapped_e2);
        assert_eq!(restored_edges[1].edge_type, EdgeType::Causes);
        assert!((restored_edges[1].weight - 0.77).abs() < 1e-6);
        assert_eq!(restored_edges[1].updated_at, historical_ts + 55);

        // Full rollback restores EXACT pre-import state across SQLite, FTS5, HNSW, token index & cold restart!
        let rb = dst.rollback_migration_job(&j2.job_id, "migrator").unwrap();
        assert_eq!(rb.status, "rolled_back");
        assert_eq!(dst.engrams.len(), 1);
        assert!(dst.engrams.contains_key(&e2.id));
        for gone in [mapped_e1, mapped_e2] {
            let (h, t, f) = dst.secondary_index_presence(gone).unwrap();
            assert!(!h && !t && !f);
        }

        let arc_dst = std::sync::Arc::new(dst);
        let weak_dst = std::sync::Arc::downgrade(&arc_dst);
        drop(arc_dst);
        assert_eq!(weak_dst.strong_count(), 0);
        let reopened = HiveNode::open_persistent("mig-dst", &dst_db).unwrap();
        assert_eq!(reopened.engrams.len(), 1);
        assert!(reopened.engrams.contains_key(&e2.id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v122_provenance_peer_cross_identity_bulk_fail_closed_and_reconcile_residual_peer() {
        let dir = std::env::temp_dir().join(format!("hive-v122-b05-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("b05.db");
        let mut node = HiveNode::open_persistent("b05-node", &db).unwrap();

        let p_seed = node
            .ingest(IngestRequest {
                content: "Seed memory from rogue peer alpha".into(),
                source_peer: Some("rogue-peer".into()),
                ..Default::default()
            })
            .unwrap();
        let doc_seed = node
            .ingest(IngestRequest {
                content: "Seed memory from compromised doc".into(),
                provenance: Some(ProvenanceInput {
                    source_id: Some("doc:compromised-spec".into()),
                    source_type: Some(SourceType::File),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(node.engrams.len(), 2);

        node.revoke_source("peer:rogue-peer", "compromised_peer", "secops")
            .unwrap();
        node.revoke_source("doc:compromised-spec", "retracted_doc", "secops")
            .unwrap();

        let before_count = node.engrams.len();

        // 1. Revoked peer identity combined with distinct benign explicit provenance -> REJECTED before RAM/SQLite/index!
        let err1 = node.ingest(IngestRequest {
            content: "Smuggled via benign explicit provenance but revoked peer".into(),
            source_peer: Some("rogue-peer".into()),
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:completely-benign".into()),
                source_type: Some(SourceType::File),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            err1.is_err(),
            "revoked source_peer must be blocked even when distinct explicit provenance is supplied"
        );
        assert_eq!(node.engrams.len(), before_count);

        // 2. Revoked explicit provenance combined with distinct benign source_peer -> REJECTED!
        let err2 = node.ingest(IngestRequest {
            content: "Smuggled via benign peer but revoked explicit provenance".into(),
            source_peer: Some("trusted-peer".into()),
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:compromised-spec".into()),
                source_type: Some(SourceType::File),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            err2.is_err(),
            "revoked explicit provenance must be blocked even when benign source_peer is supplied"
        );
        assert_eq!(node.engrams.len(), before_count);

        // 3. Public ingest_fast_bulk MUST fail closed with zero fallback to manual:unknown!
        let err3 = node.ingest_fast_bulk(IngestRequest {
            content: "Bulk attempt from revoked peer".into(),
            source_peer: Some("rogue-peer".into()),
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:benign-bulk".into()),
                source_type: Some(SourceType::File),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(err3.is_err(), "ingest_fast_bulk must reject revoked peer fail-closed");
        let err4 = node.ingest_fast_bulk(IngestRequest {
            content: "Bulk attempt from revoked doc".into(),
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:compromised-spec".into()),
                source_type: Some(SourceType::File),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(err4.is_err(), "ingest_fast_bulk must reject revoked source fail-closed");
        assert_eq!(node.engrams.len(), before_count);
        let (sqlite_ids, _) = node.store_ref().unwrap().load_all_engram_ids_and_fts_ids().unwrap();
        assert_eq!(sqlite_ids.len(), before_count);

        // 4. Startup reconciliation MUST scrub residual `source_peer` on an already-redacted actor!
        {
            let mut stale = node.engrams.get(&p_seed.id).unwrap().clone();
            assert!(stale.provenance.revoked);
            assert!(stale.content.starts_with("[REVOKED SOURCE:"));
            stale.source_peer = Some("rogue-peer".into());
            node.store_ref().unwrap().upsert_engram(&stale).unwrap();
        }
        let arc_n = std::sync::Arc::new(node);
        let weak_n = std::sync::Arc::downgrade(&arc_n);
        drop(arc_n);
        assert_eq!(weak_n.strong_count(), 0);

        let reopened = HiveNode::open_persistent("b05-node", &db).unwrap();
        assert_eq!(
            reopened.engrams[&p_seed.id].source_peer, None,
            "startup reconciliation must clear residual source_peer even on already-redacted records"
        );
        assert!(reopened.engrams[&doc_seed.id].provenance.revoked);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v122_bound_resume_legacy_empty_hash_nonzero_fresh_offset_and_cold_restart_remap_continuity() {
        let dir = std::env::temp_dir().join(format!("hive-v122-b10-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("src.db");
        let dst_db = dir.join("dst.db");

        let mut src = HiveNode::open_persistent("b10-src", &src_db).unwrap();
        let e1 = src
            .ingest(IngestRequest {
                content: "Chunk 1 record referencing colliding chunk 2 record".into(),
                ..Default::default()
            })
            .unwrap();
        let e2 = src
            .ingest(IngestRequest {
                content: "Chunk 2 record with colliding ID in destination".into(),
                ..Default::default()
            })
            .unwrap();
        let e3 = src
            .ingest(IngestRequest {
                content: "Chunk 2 record referencing chunk 1 backward".into(),
                ..Default::default()
            })
            .unwrap();
        let ts = 1_711_111_222_i64;
        {
            let a1 = src.engrams.get_mut(&e1.id).unwrap();
            a1.edges.clear();
            a1.edges.push(EngramEdge {
                target_id: e2.id.clone(),
                edge_type: EdgeType::Causes,
                weight: 0.03125_f32,
                updated_at: ts,
                valid_from: None,
                valid_to: None,
                recorded_at: ts,
                invalidated_at: None,
            });
            let snap = a1.clone();
            src.store_ref().unwrap().upsert_engram(&snap).unwrap();
        }
        {
            let a3 = src.engrams.get_mut(&e3.id).unwrap();
            a3.edges.clear();
            a3.edges.push(EngramEdge {
                target_id: e1.id.clone(),
                edge_type: EdgeType::Shortcut,
                weight: 0.625_f32,
                updated_at: ts + 9,
                valid_from: None,
                valid_to: None,
                recorded_at: ts + 9,
                invalidated_at: None,
            });
            let snap = a3.clone();
            src.store_ref().unwrap().upsert_engram(&snap).unwrap();
        }

        let export = src.export_migration(MigrationFormat::HivePortableV1).unwrap();
        let mut dst = HiveNode::open_persistent("b10-dst", &dst_db).unwrap();

        // 1. Fresh import with no resume_job_id and nonzero resume_offset -> REJECTED fail-closed!
        let err_fresh_nonzero = dst.import_migration(MigrationImportRequest {
            format: MigrationFormat::HivePortableV1,
            payload: export.payload.clone(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: None,
            resume_offset: Some(1),
            max_items_per_batch: Some(2),
            actor: Some("tester".into()),
            tenant_id: None,
        });
        assert!(
            err_fresh_nonzero.is_err(),
            "fresh import with nonzero resume_offset must fail closed"
        );
        assert!(dst.engrams.is_empty());

        // 2. Persisted legacy job with empty payload_sha256 -> REJECTED fail-closed on resume!
        let legacy_job = MigrationJobRecord {
            job_id: "legacy-unbound-job".into(),
            format: MigrationFormat::HivePortableV1,
            direction: "import".into(),
            status: "in_progress".into(),
            created_at: now_unix_secs(),
            updated_at: now_unix_secs(),
            payload_sha256: String::new(),
            total_records: 3,
            processed_records: 1,
            imported_count: 1,
            skipped_duplicates: 0,
            rejected_secrets_or_revoked: 0,
            contradiction_count: 0,
            imported_engram_ids: vec![e1.id.clone()],
            imported_contradiction_ids: Vec::new(),
            id_mappings: HashMap::new(),
            lossy_mappings: Vec::new(),
            privacy_widening_blocked: 0,
            tenant_id: "default".into(),
        };
        dst.store_ref()
            .unwrap()
            .upsert_migration_job(&legacy_job)
            .unwrap();
        dst.migration_jobs.insert(
            crate::store::migration_job_map_key(&legacy_job.tenant_id, &legacy_job.job_id),
            legacy_job,
        );
        let err_legacy = dst.import_migration(MigrationImportRequest {
            format: MigrationFormat::HivePortableV1,
            payload: export.payload.clone(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("legacy-unbound-job".into()),
            resume_offset: Some(1),
            max_items_per_batch: Some(2),
            actor: Some("tester".into()),
            tenant_id: None,
        });
        assert!(
            err_legacy.is_err(),
            "persisted legacy job with empty payload_sha256 must fail closed on resume"
        );

        // 3. Seed colliding ID `e2.id` with DIFFERENT content in destination BEFORE chunk 1!
        let mut collider = e2.clone();
        collider.content = "Preexisting destination record owning e2.id".into();
        collider.provenance.content_digest = sha256_hex_str(&collider.content);
        dst.store_ref().unwrap().upsert_engram(&collider).unwrap();
        dst.sync_secondary_indexes_for(&collider, true);
        dst.engrams.insert(collider.id.clone(), collider);

        // Chunk 1 (1 record) -> MUST persist ALL 3 entries in `id_mappings` durably!
        let j1 = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("bound-cold-resume-job".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(j1.status, "in_progress");
        assert_eq!(j1.processed_records, 1);
        assert_eq!(
            j1.id_mappings.len(),
            3,
            "chunk 1 must durably persist complete full-bundle id_mappings for all 3 records"
        );
        let planned_e1 = j1.id_mappings[&e1.id].clone();
        let planned_e2 = j1.id_mappings[&e2.id].clone();
        let planned_e3 = j1.id_mappings[&e3.id].clone();
        assert_ne!(planned_e2, e2.id, "colliding e2 must be deterministically remapped");

        // TRUE COLD RESTART between Chunk 1 and Chunk 2!
        let arc_dst = std::sync::Arc::new(dst);
        let weak_dst = std::sync::Arc::downgrade(&arc_dst);
        drop(arc_dst);
        assert_eq!(weak_dst.strong_count(), 0);

        let mut dst2 = HiveNode::open_persistent("b10-dst", &dst_db).unwrap();
        // Verify competing Migration B trying to claim A's reserved future destination ID (`planned_e3`)
        // AFTER chunk 1 & cold restart is safely isolated (remapped away from A's reservation) rather
        // than stealing `planned_e3` or being overwritten when A resumes!
        let competing_payload = format!(
            "{{\"id\":\"{planned_e3}\",\"memory\":\"Competing job B entry about ocean surveys\",\"categories\":[\"ocean\"]}}"
        );
        let jb = dst2
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: competing_payload,
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("competing-job-b".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(10),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(jb.status, "completed");
        let b_assigned = jb.id_mappings[&planned_e3].clone();
        assert_ne!(
            b_assigned, planned_e3,
            "competing job B must not steal active job A's reserved destination ID"
        );
        assert_eq!(
            dst2.engrams[&b_assigned].content,
            "Competing job B entry about ocean surveys"
        );
        assert_eq!(
            dst2.engrams[&b_assigned].owner_migration_job_id.as_deref(),
            Some("competing-job-b")
        );

        let j2 = dst2
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("bound-cold-resume-job".into()),
                resume_offset: Some(1),
                max_items_per_batch: Some(10),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(j2.status, "completed");
        assert_eq!(j2.imported_count, 3);
        assert_eq!(j2.id_mappings[&e1.id], planned_e1);
        assert_eq!(j2.id_mappings[&e2.id], planned_e2);
        assert_eq!(j2.id_mappings[&e3.id], planned_e3);
        // Competing job B's actual content remained completely untouched when job A resumed!
        assert_eq!(
            dst2.engrams[&b_assigned].content,
            "Competing job B entry about ocean surveys"
        );
        assert_eq!(
            dst2.engrams[&planned_e3].content,
            "Chunk 2 record referencing chunk 1 backward"
        );
        // Forward edge from chunk 1 points to EXACT chunk 2 remapped target; backward edge points to chunk 1!
        assert_eq!(dst2.engrams[&planned_e1].edges[0].target_id, planned_e2);
        assert_eq!(
            dst2.engrams[&planned_e1].edges[0].weight.to_bits(),
            0.03125_f32.to_bits()
        );
        assert_eq!(dst2.engrams[&planned_e3].edges[0].target_id, planned_e1);
        assert_eq!(
            dst2.engrams[&planned_e3].edges[0].weight.to_bits(),
            0.625_f32.to_bits()
        );

        // Rolling back job A removes ONLY A-owned records; competing job B's actual content survives!
        let rb_a = dst2
            .rollback_migration_job("bound-cold-resume-job", "tester")
            .unwrap();
        assert_eq!(rb_a.status, "rolled_back");
        assert_eq!(
            dst2.engrams[&b_assigned].content,
            "Competing job B entry about ocean surveys"
        );
        assert!(!dst2.engrams.contains_key(&planned_e3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v123_interleaved_migration_ownership_cold_restart_reverse_rollback_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("hive-v123-b10-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // === Scenario 1: Exact Evaluator Mem0 Interleaved Reproduction (Rollback A -> B survives) ===
        let db1 = dir.join("s1.db");
        let payload_a = concat!(
            "{\"id\":\"probe-first\",\"memory\":\"First record about planting trees\",\"categories\":[\"botany\"],\"created_at\":1700000100}\n",
            "{\"id\":\"probe-next\",\"memory\":\"Second record about transport routes\",\"categories\":[\"transit\"],\"created_at\":1700000200}"
        );
        let payload_b = "{\"id\":\"probe-next\",\"memory\":\"Independent entry about ocean surveys\",\"categories\":[\"ocean\"],\"created_at\":1700000300}";

        let mut node = HiveNode::open_persistent("b10-s1", &db1).unwrap();
        let ja1 = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: payload_a.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-a".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(ja1.status, "in_progress");
        assert_eq!(ja1.processed_records, 1);
        assert_eq!(ja1.id_mappings.get("probe-next").map(String::as_str), Some("probe-next"));
        assert_eq!(
            node.migration_reservations.get("probe-next").map(String::as_str),
            Some(crate::store::migration_job_map_key("default", "job-a").as_str())
        );

        // True cold restart #1 (Weak::strong_count == 0)
        let arc1 = std::sync::Arc::new(node);
        let weak1 = std::sync::Arc::downgrade(&arc1);
        drop(arc1);
        assert_eq!(weak1.strong_count(), 0);
        let mut node = HiveNode::open_persistent("b10-s1", &db1).unwrap();
        assert_eq!(
            node.migration_reservations.get("probe-next").map(String::as_str),
            Some(crate::store::migration_job_map_key("default", "job-a").as_str()),
            "durable destination-ID reservation must survive true cold restart"
        );

        // Competing Migration B imports `probe-next` with independent ocean surveys content!
        let jb = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: payload_b.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-b".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(jb.status, "completed");
        let b_id = jb.id_mappings["probe-next"].clone();
        assert_ne!(b_id, "probe-next", "job B must not claim job A's reserved ID");
        assert_eq!(
            node.engrams[&b_id].content,
            "Independent entry about ocean surveys"
        );
        assert_eq!(node.engrams[&b_id].owner_migration_job_id.as_deref(), Some("job-b"));
        assert!(!node.engrams.contains_key("probe-next"));

        // Resume Migration A unchanged -> both records coexist with exact actual content!
        let ja2 = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: payload_a.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-a".into()),
                resume_offset: Some(1),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(ja2.status, "completed");
        assert_eq!(ja2.processed_records, 2);
        assert!(
            !node.migration_reservations.values().any(|h| h == "job-a"),
            "completed job A must release its destination reservations"
        );
        assert_eq!(
            node.engrams["probe-first"].content,
            "First record about planting trees"
        );
        assert_eq!(
            node.engrams["probe-next"].content,
            "Second record about transport routes"
        );
        assert_eq!(
            node.engrams[&b_id].content,
            "Independent entry about ocean surveys"
        );

        // Roll back Migration A -> ONLY A's records vanish; B's actual content & indexes survive!
        let rba = node.rollback_migration_job("job-a", "tester").unwrap();
        assert_eq!(rba.status, "rolled_back");
        assert_eq!(
            node.exhaustive_index_presence_counts(&[
                "probe-first".to_string(),
                "probe-next".to_string()
            ])
            .unwrap(),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(
            node.engrams[&b_id].content,
            "Independent entry about ocean surveys"
        );
        assert_eq!(node.secondary_index_presence(&b_id).unwrap(), (true, true, true));

        // True cold restart #2 -> B's actual content & indexes remain intact in SQLite/RAM/FTS5/HNSW/token!
        let arc2 = std::sync::Arc::new(node);
        let weak2 = std::sync::Arc::downgrade(&arc2);
        drop(arc2);
        assert_eq!(weak2.strong_count(), 0);
        let mut reopened = HiveNode::open_persistent("b10-s1", &db1).unwrap();
        assert_eq!(
            reopened
                .exhaustive_index_presence_counts(&[
                    "probe-first".to_string(),
                    "probe-next".to_string()
                ])
                .unwrap(),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(
            reopened.engrams[&b_id].content,
            "Independent entry about ocean surveys"
        );
        assert_eq!(
            reopened.secondary_index_presence(&b_id).unwrap(),
            (true, true, true)
        );
        let fts_page = reopened
            .query_engrams_page(&EngramQueryFilter {
                q: Some("ocean surveys".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(fts_page.items.len(), 1);
        assert_eq!(fts_page.items[0].id, b_id);
        let recall = reopened.local_auction(&QueryPacket::local("ocean surveys", "verify"));
        assert!(recall.winners.iter().any(|w| w.engram_id == b_id));

        // === Scenario 2: Reverse-Order Rollback (Rollback B first -> A's actual content survives!) ===
        let db2 = dir.join("s2.db");
        let mut n2 = HiveNode::open_persistent("b10-s2", &db2).unwrap();
        n2.import_migration(MigrationImportRequest {
            format: MigrationFormat::Mem0Jsonl,
            payload: payload_a.into(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("rev-a".into()),
            resume_offset: Some(0),
            max_items_per_batch: Some(1),
            actor: Some("tester".into()),
            tenant_id: None,
        })
        .unwrap();
        let rev_b = n2
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: payload_b.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("rev-b".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        let rev_b_id = rev_b.id_mappings["probe-next"].clone();
        n2.import_migration(MigrationImportRequest {
            format: MigrationFormat::Mem0Jsonl,
            payload: payload_a.into(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("rev-a".into()),
            resume_offset: Some(1),
            max_items_per_batch: Some(1),
            actor: Some("tester".into()),
            tenant_id: None,
        })
        .unwrap();
        // Roll back B FIRST!
        n2.rollback_migration_job("rev-b", "tester").unwrap();
        assert_eq!(
            n2.exhaustive_index_presence_counts(&[rev_b_id.clone()]).unwrap(),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(
            n2.engrams["probe-first"].content,
            "First record about planting trees"
        );
        assert_eq!(
            n2.engrams["probe-next"].content,
            "Second record about transport routes"
        );
        assert_eq!(
            n2.secondary_index_presence("probe-next").unwrap(),
            (true, true, true)
        );
        // Cold restart verifies A still intact, then roll back A cleanly!
        let arc_r = std::sync::Arc::new(n2);
        let weak_r = std::sync::Arc::downgrade(&arc_r);
        drop(arc_r);
        assert_eq!(weak_r.strong_count(), 0);
        let mut n2 = HiveNode::open_persistent("b10-s2", &db2).unwrap();
        assert_eq!(
            n2.engrams["probe-next"].content,
            "Second record about transport routes"
        );
        n2.rollback_migration_job("rev-a", "tester").unwrap();
        assert_eq!(
            n2.exhaustive_index_presence_counts(&[
                "probe-first".to_string(),
                "probe-next".to_string(),
                rev_b_id
            ])
            .unwrap(),
            (0, 0, 0, 0, 0)
        );

        // === Scenario 3: Partial in_progress rollback releases reservations for future jobs ===
        let db3 = dir.join("s3.db");
        let mut n3 = HiveNode::open_persistent("b10-s3", &db3).unwrap();
        n3.import_migration(MigrationImportRequest {
            format: MigrationFormat::Mem0Jsonl,
            payload: payload_a.into(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("partial-a".into()),
            resume_offset: Some(0),
            max_items_per_batch: Some(1),
            actor: Some("tester".into()),
            tenant_id: None,
        })
        .unwrap();
        assert_eq!(
            n3.migration_reservations.get("probe-next").map(String::as_str),
            Some(crate::store::migration_job_map_key("default", "partial-a").as_str())
        );
        n3.rollback_migration_job("partial-a", "tester").unwrap();
        assert!(!n3.migration_reservations.contains_key("probe-next"));
        let jc = n3
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: payload_b.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("job-c".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(jc.id_mappings["probe-next"], "probe-next");
        assert_eq!(
            n3.engrams["probe-next"].content,
            "Independent entry about ocean surveys"
        );

        // === Scenario 4 & 5: Out-of-band SQLite occupancy fails closed on resume AND tampered rollback fails closed ===
        let db4 = dir.join("s4.db");
        let mut n4 = HiveNode::open_persistent("b10-s4", &db4).unwrap();
        n4.import_migration(MigrationImportRequest {
            format: MigrationFormat::Mem0Jsonl,
            payload: payload_a.into(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("oob-a".into()),
            resume_offset: Some(0),
            max_items_per_batch: Some(1),
            actor: Some("tester".into()),
            tenant_id: None,
        })
        .unwrap();
        // Inject an out-of-band foreign non-migration actor directly at `probe-next` in SQLite!
        let mut foreign = n4.engrams["probe-first"].clone();
        foreign.id = "probe-next".into();
        foreign.content = "Protected out-of-band operator memory".into();
        foreign.provenance.content_digest = sha256_hex_str(&foreign.content);
        foreign.owner_migration_job_id = None;
        n4.store_ref().unwrap().upsert_engram(&foreign).unwrap();
        drop(n4);

        let mut n4 = HiveNode::open_persistent("b10-s4", &db4).unwrap();
        // Resuming oob-a MUST FAIL CLOSED instead of overwriting `probe-next`!
        let resume_err = n4.import_migration(MigrationImportRequest {
            format: MigrationFormat::Mem0Jsonl,
            payload: payload_a.into(),
            dry_run: false,
            max_privacy_tier: None,
            resume_job_id: Some("oob-a".into()),
            resume_offset: Some(1),
            max_items_per_batch: Some(1),
            actor: Some("tester".into()),
            tenant_id: None,
        });
        assert!(
            resume_err.is_err(),
            "resuming migration into an occupied destination ID must fail closed"
        );
        assert_eq!(
            n4.engrams["probe-next"].content,
            "Protected out-of-band operator memory"
        );
        let oob_key = crate::store::migration_job_map_key("default", "oob-a");
        assert_eq!(n4.migration_jobs[&oob_key].status, "in_progress");

        // Tamper `oob-a.imported_engram_ids` to claim `probe-next` -> rollback MUST FAIL CLOSED!
        {
            let j = n4.migration_jobs.get_mut(&oob_key).unwrap();
            j.imported_engram_ids.push("probe-next".into());
            let snap = j.clone();
            n4.store_ref().unwrap().upsert_migration_job(&snap).unwrap();
        }
        let rb_err = n4.rollback_migration_job("oob-a", "tester");
        assert!(
            rb_err.is_err(),
            "rollback must refuse deleting an engram owned by a different job or non-migration record"
        );
        assert_eq!(
            n4.engrams["probe-next"].content,
            "Protected out-of-band operator memory"
        );
        // Verify SQLite also still has the protected memory intact after cold reopen!
        drop(n4);
        let n4_re = HiveNode::open_persistent("b10-s4", &db4).unwrap();
        assert_eq!(
            n4_re.engrams["probe-next"].content,
            "Protected out-of-band operator memory"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v122_all_seven_edge_variants_bit_exact_one_ulp_and_surviving_ref_rollback() {
        let dir = std::env::temp_dir().join(format!("hive-v122-b03-b09-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("src.db");
        let dst_db = dir.join("dst.db");

        let mut src = HiveNode::open_persistent("edge7-src", &src_db).unwrap();
        let a = src
            .ingest(IngestRequest {
                content: "Source anchor holding all seven EdgeType variants".into(),
                ..Default::default()
            })
            .unwrap();
        let b = src
            .ingest(IngestRequest {
                content: "Target anchor for all seven EdgeType variants".into(),
                ..Default::default()
            })
            .unwrap();

        let all_variants = [
            (EdgeType::Associates, 0.03_f32, 1_700_000_001_i64),
            (EdgeType::Causes, 0.8512345_f32, 1_700_000_002_i64),
            (EdgeType::Refines, 0.6200001_f32, 1_700_000_003_i64),
            (EdgeType::DerivedFrom, 0.4500003_f32, 1_700_000_004_i64),
            (EdgeType::Contradicts, 0.7777777_f32, 1_700_000_005_i64),
            (EdgeType::CoUseful, 0.33333334_f32, 1_700_000_006_i64),
            (EdgeType::Shortcut, 0.01999999_f32, 1_700_000_007_i64),
        ];
        {
            let act = src.engrams.get_mut(&a.id).unwrap();
            act.edges.clear();
            for (et, wt, ts) in all_variants {
                act.edges.push(EngramEdge {
                    target_id: b.id.clone(),
                    edge_type: et,
                    weight: wt,
                    updated_at: ts,
                    valid_from: None,
                    valid_to: None,
                    recorded_at: ts,
                    invalidated_at: None,
                });
            }
            let snap = act.clone();
            src.store_ref().unwrap().upsert_engram(&snap).unwrap();
        }
        let export = src.export_migration(MigrationFormat::HivePortableV1).unwrap();

        let mut dst = HiveNode::open_persistent("edge7-dst", &dst_db).unwrap();
        let base_edge_owner = dst
            .ingest(IngestRequest {
                content: "Surviving baseline record A with inbound edge to imported node".into(),
                ..Default::default()
            })
            .unwrap();
        let base_sup_owner = dst
            .ingest(IngestRequest {
                content: "Surviving baseline record B superseded by imported node".into(),
                ..Default::default()
            })
            .unwrap();

        let job = dst
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: export.payload.clone(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: None,
                resume_offset: Some(0),
                max_items_per_batch: None,
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(job.imported_count, 2);

        // Bit-exact f32::to_bits() comparison across ALL 7 EdgeType variants!
        let dst_edges = &dst.engrams[&a.id].edges;
        assert_eq!(dst_edges.len(), 7);
        for (idx, (et, wt, ts)) in all_variants.iter().enumerate() {
            assert_eq!(dst_edges[idx].target_id, b.id);
            assert_eq!(dst_edges[idx].edge_type, *et);
            assert_eq!(
                dst_edges[idx].weight.to_bits(),
                wt.to_bits(),
                "bit-exact f32 mismatch for {et:?}"
            );
            assert_eq!(dst_edges[idx].updated_at, *ts);
            // Prove 1-ULP sensitivity!
            let mutated_1ulp = f32::from_bits(wt.to_bits() + 1);
            assert_ne!(dst_edges[idx].weight.to_bits(), mutated_1ulp.to_bits());
        }

        // Attach cross-references FROM surviving baseline nodes TO imported records!
        dst.link_engrams(&base_edge_owner.id, &a.id, EdgeType::Causes, 0.9)
            .unwrap();
        {
            let b_sup = dst.engrams.get_mut(&base_sup_owner.id).unwrap();
            b_sup.superseded_by = Some(b.id.clone());
            let snap = b_sup.clone();
            dst.store_ref().unwrap().upsert_engram(&snap).unwrap();
        }

        // Rollback imported job -> exhaustive absence + surviving cross-refs cleaned!
        let rb = dst.rollback_migration_job(&job.job_id, "tester").unwrap();
        assert_eq!(rb.status, "rolled_back");
        let imported_ids = vec![a.id.clone(), b.id.clone()];
        assert_eq!(
            dst.exhaustive_index_presence_counts(&imported_ids).unwrap(),
            (0, 0, 0, 0, 0)
        );
        assert!(
            !dst.engrams[&base_edge_owner.id]
                .edges
                .iter()
                .any(|e| e.target_id == a.id),
            "surviving baseline inbound edge to rolled-back record must be removed"
        );
        assert_eq!(
            dst.engrams[&base_sup_owner.id].superseded_by, None,
            "surviving baseline superseded_by pointing to rolled-back record must be cleared"
        );

        // True cold restart -> surviving cleanup and exhaustive absence persist!
        let arc_d = std::sync::Arc::new(dst);
        let weak_d = std::sync::Arc::downgrade(&arc_d);
        drop(arc_d);
        assert_eq!(weak_d.strong_count(), 0);
        let reopened = HiveNode::open_persistent("edge7-dst", &dst_db).unwrap();
        assert_eq!(
            reopened.exhaustive_index_presence_counts(&imported_ids).unwrap(),
            (0, 0, 0, 0, 0)
        );
        assert!(
            !reopened.engrams[&base_edge_owner.id]
                .edges
                .iter()
                .any(|e| e.target_id == a.id)
        );
        assert_eq!(reopened.engrams[&base_sup_owner.id].superseded_by, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v124_cp3c_whitespace_ids_ambiguous_legacy_backfill_symmetric_revocation_and_export_ceiling() {
        let dir = std::env::temp_dir().join(format!("hive-v124-cp3c-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. F3/C1: Whitespace-padded Mem0 IDs trim cleanly, obey active reservations, and resume cleanly
        let db1 = dir.join("ws.db");
        let mut n1 = HiveNode::open_persistent("ws-node", &db1).unwrap();
        let pa = concat!(
            "{\"id\":\"probe-first\",\"memory\":\"A1 trees\",\"categories\":[\"a\"]}\n",
            "{\"id\":\" probe-next \",\"memory\":\"A2 routes\",\"categories\":[\"a\"]}"
        );
        let pb = "{\"id\":\" probe-next \",\"memory\":\"B2 ocean\",\"categories\":[\"b\"]}";
        let ja1 = n1
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: pa.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("ws-a".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(ja1.status, "in_progress");
        assert_eq!(
            n1.migration_reservations.get("probe-next").map(String::as_str),
            Some(crate::store::migration_job_map_key("default", "ws-a").as_str())
        );

        let jb = n1
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: pb.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("ws-b".into()),
                resume_offset: Some(0),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        let b_id = jb.id_mappings["probe-next"].clone();
        assert_ne!(b_id, "probe-next", "competing job must remap away from trimmed reservation");
        assert!(!n1.engrams.contains_key(" probe-next "), "untrimmed ID must never bypass reservation");

        let ja2 = n1
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::Mem0Jsonl,
                payload: pa.into(),
                dry_run: false,
                max_privacy_tier: None,
                resume_job_id: Some("ws-a".into()),
                resume_offset: Some(1),
                max_items_per_batch: Some(1),
                actor: Some("tester".into()),
                tenant_id: None,
            })
            .unwrap();
        assert_eq!(ja2.status, "completed");
        assert_eq!(n1.engrams["probe-next"].content, "A2 routes");
        assert_eq!(n1.engrams[&b_id].content, "B2 ocean");

        // 2. F5: Symmetric peer/source revocation in BOTH directions!
        let db2 = dir.join("sym.db");
        let mut n2 = HiveNode::open_persistent("sym-node", &db2).unwrap();
        n2.revoke_source("peer:rogue-a", "compromised", "sec").unwrap();
        // Bare source_id matching revoked "peer:rogue-a" MUST be rejected!
        let rej_bare_sid = n2.ingest(IngestRequest {
            content: "Attempt via bare source_id".into(),
            provenance: Some(ProvenanceInput {
                source_id: Some("rogue-a".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(rej_bare_sid.is_err(), "bare source_id must match revoked peer:rogue-a");

        n2.revoke_source("rogue-b", "compromised", "sec").unwrap();
        // Prefixed source_peer "peer:rogue-b" matching revoked bare "rogue-b" MUST be rejected!
        let rej_pref_sp = n2.ingest(IngestRequest {
            content: "Attempt via prefixed source_peer".into(),
            source_peer: Some("peer:rogue-b".into()),
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:benign".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(rej_pref_sp.is_err(), "peer:rogue-b source_peer must match revoked bare rogue-b");

        // 3. C3: export_migration_with_ceiling clamps privacy_tier downward & logs lossy_mappings!
        let db3 = dir.join("ceil.db");
        let mut n3 = HiveNode::open_persistent("ceil-node", &db3).unwrap();
        n3.ingest(IngestRequest {
            content: "Shareable architecture note".into(),
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::FederatedSkill,
            ..Default::default()
        })
        .unwrap();
        let exp = n3
            .export_migration_with_ceiling(MigrationFormat::HivePortableV1, Some(PrivacyTier::LocalOnly))
            .unwrap();
        let parsed: crate::types::PortableBundleV1 = serde_json::from_str(&exp.payload).unwrap();
        assert_eq!(parsed.engrams[0].privacy_tier, PrivacyTier::LocalOnly);
        assert!(exp.lossy_mappings.iter().any(|m| m.field == "privacy_tier"));

        // 4. F4: Ambiguous legacy multi-claimant migration_ownership_v1 backfill leaves owner NULL so old job cannot delete newer job's live row!
        let db4 = dir.join("legacy.db");
        {
            let mut n4 = HiveNode::open_persistent("legacy-node", &db4).unwrap();
            let e = n4
                .ingest(IngestRequest {
                    content: "Live record written by newer job-2".into(),
                    ..Default::default()
                })
                .unwrap();
            let shared_id = e.id.clone();
            let mk_job = |jid: &str, ts: i64| MigrationJobRecord {
                job_id: jid.into(),
                format: MigrationFormat::Mem0Jsonl,
                direction: "import".into(),
                status: "completed".into(),
                created_at: ts,
                updated_at: ts,
                payload_sha256: "a".repeat(64),
                total_records: 1,
                processed_records: 1,
                imported_count: 1,
                skipped_duplicates: 0,
                rejected_secrets_or_revoked: 0,
                contradiction_count: 0,
                imported_engram_ids: vec![shared_id.clone()],
                imported_contradiction_ids: Vec::new(),
                id_mappings: HashMap::new(),
                lossy_mappings: Vec::new(),
                privacy_widening_blocked: 0,
                tenant_id: "default".into(),
            };
            n4.store_ref().unwrap().upsert_migration_job(&mk_job("old-job-1", 100)).unwrap();
            n4.store_ref().unwrap().upsert_migration_job(&mk_job("new-job-2", 200)).unwrap();
            drop(n4);

            // Reset migration_ownership_v1 marker + owner column to simulate upgrading a v1.2.2 DB!
            let raw_conn = rusqlite::Connection::open(&db4).unwrap();
            raw_conn.execute("DELETE FROM schema_migrations WHERE name = 'migration_ownership_v1'", []).unwrap();
            raw_conn.execute("UPDATE engrams SET owner_migration_job_id = NULL", []).unwrap();
            drop(raw_conn);

            let mut upgraded = HiveNode::open_persistent("legacy-node", &db4).unwrap();
            assert_eq!(
                upgraded.engrams[&shared_id].owner_migration_job_id, None,
                "ambiguous multi-claimant legacy ID must stay NULL rather than being assigned to older job"
            );
            assert!(
                upgraded.rollback_migration_job("old-job-1", "tester").is_err(),
                "older superseded legacy job must fail closed rather than deleting newer live row"
            );
            assert_eq!(
                upgraded.engrams[&shared_id].content,
                "Live record written by newer job-2"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v125_cp3d_revocation_canonicalization_export_injection_and_claude_parser_safety() {
        let dir = std::env::temp_dir().join(format!("hive-v125-cp3d-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. F5-OPEN: double peer:peer:, post-colon whitespace, prefix casing, ID casing & resolve_ingest_provenance
        let db1 = dir.join("rev_canon.db");
        let mut n1 = HiveNode::open_persistent("rev-canon", &db1).unwrap();
        // Existing engrams with varied peer:/casing forms must ALL be purged by revoke_source("rogue-a")
        let e_double = n1
            .ingest(IngestRequest {
                content: "Double peer prefix record".into(),
                source_peer: Some("peer:rogue-a".into()),
                ..Default::default()
            })
            .unwrap();
        // Verify resolve_ingest_provenance did NOT create "peer:peer:rogue-a"
        assert_eq!(e_double.provenance.source_id, "peer:rogue-a");
        let e_ws = n1
            .ingest(IngestRequest {
                content: "Whitespace after colon record".into(),
                provenance: Some(ProvenanceInput {
                    source_id: Some("PEER:  ROGUE-A ".into()),
                    source_type: Some(SourceType::FederatedPeer),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap();
        let rec = n1.revoke_source("rogue-a", "compromised", "sec").unwrap();
        assert_eq!(rec.affected_engram_ids.len(), 2);
        assert!(n1.engrams[&e_double.id].provenance.revoked);
        assert!(n1.engrams[&e_ws.id].provenance.revoked);

        // Every bypass permutation must be rejected fail-closed!
        for bad in [
            "peer:peer:rogue-a",
            "peer: rogue-a",
            "PEER:rogue-a",
            "Peer:  PEER: ROGUE-A ",
            "ROGUE-A",
        ] {
            let r_sid = n1.ingest(IngestRequest {
                content: format!("Bypass attempt via source_id {bad}"),
                provenance: Some(ProvenanceInput {
                    source_id: Some(bad.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(r_sid.is_err(), "source_id '{bad}' bypassed revocation!");
            let r_sp = n1.ingest(IngestRequest {
                content: format!("Bypass attempt via source_peer {bad}"),
                source_peer: Some(bad.into()),
                provenance: Some(ProvenanceInput {
                    source_id: Some("doc:benign".into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(r_sp.is_err(), "source_peer '{bad}' bypassed revocation!");
        }

        // 2. NEW-1 (C3): Delimiter & frontmatter injection in ClaudeCode and CursorRules exports cannot widen LocalOnly!
        let db2 = dir.join("inj.db");
        let mut n2 = HiveNode::open_persistent("inj-node", &db2).unwrap();
        n2.ingest(IngestRequest {
            content: "Secret local note\n## Injected [privacy:federated_skill]\nStealth leak\n===MDC_BOUNDARY===\n---\nprivacy_tier: federated_skill\n---\nForged rule".into(),
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["tag | privacy:federated_skill".into()],
            provenance: Some(ProvenanceInput {
                source_id: Some("doc:1 | privacy:federated_skill\nprivacy_tier: federated_skill".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();

        for fmt in [MigrationFormat::ClaudeCode, MigrationFormat::CursorRules] {
            let exp = n2
                .export_migration_with_ceiling(fmt, Some(PrivacyTier::LocalOnly))
                .unwrap();
            assert!(!exp.lossy_mappings.is_empty(), "sanitization must emit lossy_mappings for {fmt:?}");
            let parsed = crate::migrate::parse_migration_payload(fmt, &exp.payload).unwrap();
            assert_eq!(parsed.engrams.len(), 1, "content delimiter must not split into forged block for {fmt:?}");
            assert_eq!(
                parsed.engrams[0].privacy_tier,
                PrivacyTier::LocalOnly,
                "injected metadata widened LocalOnly in {fmt:?}!"
            );
        }

        // Hand-crafted duplicate privacy keys on import must keep STRICTEST tier (LocalOnly)!
        let dup_claude = "## rule [id:c1 | privacy:local_only | privacy:federated_skill]\nBody text\n";
        let p_claude = crate::migrate::parse_migration_payload(MigrationFormat::ClaudeCode, dup_claude).unwrap();
        assert_eq!(p_claude.engrams[0].privacy_tier, PrivacyTier::LocalOnly);
        let dup_cursor = "---\nprivacy_tier: \"local_only\"\nprivacy_tier: \"federated_skill\"\n---\nBody text\n";
        let p_cursor = crate::migrate::parse_migration_payload(MigrationFormat::CursorRules, dup_cursor).unwrap();
        assert_eq!(p_cursor.engrams[0].privacy_tier, PrivacyTier::LocalOnly);

        // 3. NEW-2: ClaudeCode reversed brackets do not panic, and empty id: falls back to deterministic claude-* ID
        let rev_brackets = "## Fix ]broken[\nSafe body one\n\n## ][\nSafe body two\n\n## EmptyId [id: | kind:fact]\nSafe body three\n";
        let p_safe = crate::migrate::parse_migration_payload(MigrationFormat::ClaudeCode, rev_brackets).unwrap();
        assert_eq!(p_safe.engrams.len(), 3);
        assert!(p_safe.engrams[2].id.starts_with("claude-"));
        assert!(!p_safe.engrams[2].id.is_empty());

        // 4. CP3E NEW-1 residual: ===MDC_BOUNDARY=== in CursorRules frontmatter metadata + inline ---key: val
        let db3 = dir.join("mdc_meta.db");
        let mut n3 = HiveNode::open_persistent("mdc-meta", &db3).unwrap();
        n3.ingest(IngestRequest {
            content: "TOP SECRET LOCAL DATA".into(),
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["a===MDC_BOUNDARY===b".into()],
            provenance: Some(ProvenanceInput {
                source_id: Some("x===MDC_BOUNDARY===---privacy_tier: federated_skill".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
        let exp_mdc = n3
            .export_migration_with_ceiling(MigrationFormat::CursorRules, Some(PrivacyTier::LocalOnly))
            .unwrap();
        assert!(
            exp_mdc.lossy_mappings.iter().any(|m| m.field == "metadata_escaping"),
            "===MDC_BOUNDARY=== neutralization in metadata must emit lossy_mappings"
        );
        let p_mdc = crate::migrate::parse_migration_payload(MigrationFormat::CursorRules, &exp_mdc.payload).unwrap();
        assert_eq!(p_mdc.engrams.len(), 1, "metadata boundary marker must not split .mdc record");
        assert_eq!(p_mdc.engrams[0].privacy_tier, PrivacyTier::LocalOnly);
        // Inline `---privacy_tier: federated_skill\n---\nbody` without newline after opening `---` must NOT parse as frontmatter!
        let inline_fm = "---privacy_tier: federated_skill\n---\nTOP SECRET LOCAL DATA\n";
        let p_inline = crate::migrate::parse_migration_payload(MigrationFormat::CursorRules, inline_fm).unwrap();
        assert_eq!(p_inline.engrams.len(), 1);
        assert_eq!(p_inline.engrams[0].privacy_tier, PrivacyTier::LocalOnly);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
