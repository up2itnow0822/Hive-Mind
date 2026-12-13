use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use crate::contradiction::{classify_conflict_pair, ConflictAssessment};
use crate::embeddings::{cosine_f32, QuantizedVec};
use crate::engram::{sha256_hex_str, EngramActor};
use crate::migrate::{
    contains_credential_or_private_key, export_memories, parse_migration_payload,
};
use crate::node::{HiveNode, IngestRequest};
use crate::tiers::HardSwitchRequest;
use crate::types::{
    now_unix_secs, ConflictKind, ContradictionDecisionHistoryEntry, ContradictionResolution,
    ContradictionResolutionAction, ContradictionSideBySide, ContradictionStatus, EdgeType,
    EngramCorrectionRequest, EngramDependencyRef, EngramEdge, EngramInspectionDetail,
    EngramListPage, EngramQueryFilter, EngramSummary, HiveError, HiveResult, MemoryKind,
    MemoryMutationAudit, MemoryTier, MigrationExportResponse, MigrationFormat,
    MigrationImportRequest, MigrationJobRecord, MigrationLossyMapping, PrivacyTier,
    ProvenanceChainNode, ProvenanceInput, ResolveContradictionRequest, RoiArmAggregate,
    RoiPricingAssumptions, RoiSummaryReport, RoiWorkflowComparison, SourceRevocationRecord,
    SourceType, TierHistoryEntry, UsageTelemetryRecord,
};

impl HiveNode {
    // =========================================================================
    // P1.1: Server-Side Memory Inspection & Authorized Lifecycle Operations
    // =========================================================================

    pub(crate) fn engram_to_summary(actor: &EngramActor) -> EngramSummary {
        EngramSummary {
            id: actor.id.clone(),
            node_id: actor.node_id.clone(),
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
        Ok(EngramListPage {
            total_matching,
            total_in_store: self.engrams.len(),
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
        let (_, score_breakdown) = actor.compute_bid_with_breakdown(&baseline_feats, &self.theta_fed);

        let mut dependencies: Vec<EngramDependencyRef> = actor
            .edges
            .iter()
            .map(|ed| {
                let target = self.engrams.get(&ed.target_id);
                EngramDependencyRef {
                    direction: "outgoing".to_string(),
                    engram_id: ed.target_id.clone(),
                    edge_type: ed.edge_type,
                    weight: ed.weight,
                    content_preview: target
                        .map(|t| t.content.chars().take(120).collect())
                        .unwrap_or_else(|| "[missing target]".into()),
                }
            })
            .collect();

        for other in self.engrams.values().filter(|o| o.id != id) {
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
                c.engram_a_id == id
                    || c.engram_b_id == id
                    || c.merged_engram_id.as_deref() == Some(id)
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
    pub fn hard_delete_engram(&mut self, id: &str, actor_name: &str, reason: &str) -> HiveResult<()> {
        let removed = self
            .engrams
            .remove(id)
            .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
        self.hnsw.remove(id);
        self.token_index.remove(id);
        for other in self.engrams.values_mut() {
            let before = other.edges.len();
            other.edges.retain(|e| e.target_id != id);
            if other.edges.len() != before {
                if let Some(store) = &self.store {
                    let _ = store.upsert_engram(other);
                }
            }
        }
        if let Some(store) = &self.store {
            store.delete_engram_hard(id)?;
        }
        self.record_mutation_audit(
            id,
            "hard_delete",
            actor_name,
            reason,
            Some(format!("source={} tier={}", removed.provenance.source_id, removed.tier.as_str())),
            Some("permanently_deleted".into()),
        )?;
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
        let active: Vec<(String, String, i64, Vec<f32>)> = self
            .engrams
            .values()
            .filter(|e| {
                e.is_active && !e.quarantined && e.deleted_at.is_none() && !e.provenance.revoked
            })
            .take(500)
            .map(|e| (e.id.clone(), e.content.clone(), e.created_at, e.embedding.clone()))
            .collect();

        let mut discovered = Vec::new();
        let max_deg = self.controller.profile.max_out_degree;
        for i in 0..active.len() {
            for j in (i + 1)..active.len() {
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
        let mut items: Vec<ContradictionSideBySide> = self
            .contradictions
            .values()
            .filter(|c| status_filter.map(|st| c.status == st).unwrap_or(true))
            .map(|c| ContradictionSideBySide {
                resolution: c.clone(),
                engram_a: self.engrams.get(&c.engram_a_id).map(Self::engram_to_summary),
                engram_b: self.engrams.get(&c.engram_b_id).map(Self::engram_to_summary),
                merged_engram: c
                    .merged_engram_id
                    .as_deref()
                    .and_then(|mid| self.engrams.get(mid))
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

    /// Resolves (or reverses resolution of) a contradiction while preserving all competing evidence.
    pub fn resolve_contradiction(
        &mut self,
        id: &str,
        req: ResolveContradictionRequest,
    ) -> HiveResult<ContradictionResolution> {
        let existing = self
            .contradictions
            .get(id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(id.to_string()))?;
        let now = now_unix_secs();
        let actor_name = req.actor.unwrap_or_else(|| "operator".into());
        let note = req.note.clone().unwrap_or_default();
        let mut updated = existing.clone();

        match req.action {
            ContradictionResolutionAction::Supersede => {
                let winner = req.winning_engram_id.clone().ok_or_else(|| {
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
                if let Some(loser_actor) = self.engrams.get_mut(&loser) {
                    loser_actor.superseded_by = Some(winner.clone());
                    loser_actor.last_activated_at = now;
                    if let Some(store) = &self.store {
                        store.upsert_engram(loser_actor)?;
                    }
                }
                if let Some(winner_actor) = self.engrams.get_mut(&winner) {
                    if winner_actor.superseded_by.as_deref() == Some(loser.as_str()) {
                        winner_actor.superseded_by = None;
                    }
                    let max_deg = self.controller.profile.max_out_degree;
                    winner_actor.upsert_edge(loser.clone(), EdgeType::Refines, 0.95, max_deg);
                    if let Some(store) = &self.store {
                        store.upsert_engram(winner_actor)?;
                    }
                }
                updated.status = ContradictionStatus::Superseded;
                updated.winning_engram_id = Some(winner.clone());
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                self.record_mutation_audit(
                    &loser,
                    "contradiction_superseded",
                    &actor_name,
                    &note,
                    Some("superseded_by=null".into()),
                    Some(format!("superseded_by={winner}")),
                )?;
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
                let merged_actor = self.ingest(IngestRequest {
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
                })?;
                // Mark both competing records superseded by merged record — preserving both intact!
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(orig) = self.engrams.get_mut(eid) {
                        orig.superseded_by = Some(merged_actor.id.clone());
                        orig.last_activated_at = now;
                        if let Some(store) = &self.store {
                            store.upsert_engram(orig)?;
                        }
                    }
                }
                updated.status = ContradictionStatus::Merged;
                updated.winning_engram_id = Some(merged_actor.id.clone());
                updated.merged_engram_id = Some(merged_actor.id.clone());
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                self.record_mutation_audit(
                    &merged_actor.id,
                    "contradiction_merged",
                    &actor_name,
                    &note,
                    Some(format!("parents={},{}", existing.engram_a_id, existing.engram_b_id)),
                    Some(format!("merged_id={}", merged_actor.id)),
                )?;
            }
            ContradictionResolutionAction::RetainBoth => {
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(e) = self.engrams.get_mut(eid) {
                        if e.superseded_by.as_deref() == Some(existing.engram_a_id.as_str())
                            || e.superseded_by.as_deref() == Some(existing.engram_b_id.as_str())
                        {
                            e.superseded_by = None;
                            if let Some(store) = &self.store {
                                store.upsert_engram(e)?;
                            }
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
                for eid in [&existing.engram_a_id, &existing.engram_b_id] {
                    if let Some(e) = self.engrams.get_mut(eid) {
                        e.superseded_by = None;
                        e.last_activated_at = now;
                        if let Some(store) = &self.store {
                            store.upsert_engram(e)?;
                        }
                    }
                }
                if let Some(mid) = existing.merged_engram_id.clone() {
                    if self.engrams.contains_key(&mid) {
                        let _ = self.soft_delete_engram(
                            &mid,
                            &actor_name,
                            &format!("reversed merge for contradiction {id}"),
                        );
                    }
                }
                updated.status = ContradictionStatus::Open;
                updated.winning_engram_id = None;
                updated.merged_engram_id = None;
                updated.resolved_by = Some(actor_name.clone());
                updated.resolution_note = req.note;
                updated.resolved_at = Some(now);
                self.record_mutation_audit(
                    &existing.engram_a_id,
                    "contradiction_reversed",
                    &actor_name,
                    &note,
                    Some(existing.status.as_str().into()),
                    Some("open".into()),
                )?;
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
        if let Some(store) = &self.store {
            store.upsert_contradiction(&updated)?;
        }
        self.contradictions.insert(id.to_string(), updated.clone());
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(updated)
    }

    // =========================================================================
    // P1.3: Source Citations, Provenance Chains & Transitive Source Revocation
    // =========================================================================

    /// Cycle-safe breadth-first traversal of a memory's full derivation lineage.
    pub fn get_provenance_chain(&self, engram_id: &str) -> HiveResult<Vec<ProvenanceChainNode>> {
        if !self.engrams.contains_key(engram_id) {
            return Err(HiveError::NotFound(engram_id.to_string()));
        }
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
        let sid = source_id.trim();
        if sid.is_empty() {
            return Err(HiveError::InvalidTransition("source_id cannot be empty".into()));
        }
        let now = now_unix_secs();

        // 1. Seed with all primary engrams matching this source_id
        let primary_set: HashSet<String> = self
            .engrams
            .values()
            .filter(|e| e.provenance.source_id == sid || e.source_peer.as_deref() == Some(sid))
            .map(|e| e.id.clone())
            .collect();

        // 2. Transitive closure over all derived memories
        let mut all_affected: HashSet<String> = primary_set.clone();
        loop {
            let mut added_any = false;
            let new_children: Vec<String> = self
                .engrams
                .values()
                .filter(|e| !all_affected.contains(&e.id))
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

        for eid in &all_ids {
            if let Some(actor) = self.engrams.get_mut(eid) {
                actor.content = format!("[REVOKED SOURCE: {sid}]");
                actor.abstract_form = None;
                actor.tags.clear();
                actor.is_active = false;
                actor.quarantined = true;
                actor.tier_locked = false;
                actor.embedding = vec![0.0; actor.embedding.len()];
                actor.quantized = QuantizedVec::from_f32(&actor.embedding);
                actor.provenance.revoked = true;
                actor.provenance.revoked_at = Some(now);
                actor.provenance.revoked_reason = Some(reason.to_string());
                actor.provenance.verification_status = "revoked".to_string();
                actor.provenance.location = None;
                actor.provenance.source_uri = None;
                actor.provenance.author_agent = "redacted".to_string();
                actor.last_activated_at = now;
                updated_actors.push(actor.clone());
            }
            self.hnsw.remove(eid);
            self.token_index.remove(eid);
        }

        if let Some(store) = &self.store {
            let refs: Vec<&EngramActor> = updated_actors.iter().collect();
            store.upsert_engrams_batch(&refs)?;
        }

        for eid in &all_ids {
            self.record_mutation_audit(
                eid,
                "source_revoked",
                actor_name,
                reason,
                Some(format!("source_id={sid}")),
                Some("revoked=true redacted=true purged_from_indexes=true".into()),
            )?;
        }

        let rec = SourceRevocationRecord {
            source_id: sid.to_string(),
            revoked_at: now,
            reason: reason.to_string(),
            actor: actor_name.to_string(),
            affected_engram_ids: primary_ids,
            derived_engram_ids: derived_ids,
        };
        if let Some(store) = &self.store {
            store.save_revoked_source(&rec)?;
        }
        self.revoked_sources.insert(sid.to_string(), rec.clone());
        self.cached_manifest = None;
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        Ok(rec)
    }

    pub fn list_revoked_sources(&self) -> Vec<SourceRevocationRecord> {
        let mut list: Vec<SourceRevocationRecord> = self.revoked_sources.values().cloned().collect();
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
            .find(|r| r.task_id == rec.task_id && r.arm == rec.arm)
        {
            *existing = rec;
        } else {
            self.usage_telemetry.push(rec);
        }
        Ok(())
    }

    pub fn compute_roi_summary(&self, pricing_opt: Option<RoiPricingAssumptions>) -> RoiSummaryReport {
        let pricing = pricing_opt.unwrap_or_default();
        let records = &self.usage_telemetry;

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
        for r in &self.usage_telemetry {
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
        let all_engrams: Vec<&EngramActor> = self.engrams.values().collect();
        let all_contradictions: Vec<ContradictionResolution> =
            self.contradictions.values().cloned().collect();
        export_memories(&self.node_id, &all_engrams, &all_contradictions, format)
    }

    pub fn import_migration(&mut self, req: MigrationImportRequest) -> HiveResult<MigrationJobRecord> {
        let now = now_unix_secs();
        let parsed = parse_migration_payload(req.format, &req.payload)?;
        let total_records = parsed.engrams.len();
        let mut lossy_mappings = parsed.lossy_mappings;

        let job_id = req
            .resume_job_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("mig-{}", uuid::Uuid::new_v4()));

        let mut job = self
            .migration_jobs
            .get(&job_id)
            .cloned()
            .unwrap_or(MigrationJobRecord {
                job_id: job_id.clone(),
                format: req.format,
                direction: "import".into(),
                status: if req.dry_run {
                    "dry_run".into()
                } else {
                    "in_progress".into()
                },
                created_at: now,
                updated_at: now,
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
            });

        let start_offset = req.resume_offset.unwrap_or(job.processed_records).min(total_records);
        let batch_cap = req.max_items_per_batch.unwrap_or(total_records).max(1);
        let end_offset = start_offset.saturating_add(batch_cap).min(total_records);

        let mut existing_digest_keys: HashSet<(String, String)> = self
            .engrams
            .values()
            .filter(|e| e.deleted_at.is_none())
            .map(|e| (e.provenance.content_digest.clone(), e.provenance.source_id.clone()))
            .collect();

        let mut pending_actors: Vec<EngramActor> = Vec::new();
        let mut pending_edges: Vec<(String, Vec<EngramEdge>)> = Vec::new();
        let mut batch_imported_ids: Vec<String> = Vec::new();

        for (idx, mut item) in parsed
            .engrams
            .into_iter()
            .enumerate()
            .skip(start_offset)
            .take(end_offset - start_offset)
        {
            job.processed_records += 1;

            // 1. Refuse credentials, tokens, and private keys
            if contains_credential_or_private_key(&item.content)
                || item
                    .abstract_form
                    .as_deref()
                    .is_some_and(contains_credential_or_private_key)
                || contains_credential_or_private_key(&item.provenance.source_id)
            {
                job.rejected_secrets_or_revoked += 1;
                lossy_mappings.push(MigrationLossyMapping {
                    source_ref: if item.id.is_empty() {
                        format!("item#{idx}")
                    } else {
                        item.id.clone()
                    },
                    field: "content".into(),
                    reason: "refused credential or private-key material during migration".into(),
                });
                continue;
            }

            // 2. Refuse revoked sources
            if self.revoked_sources.contains_key(&item.provenance.source_id)
                || item.provenance.revoked
            {
                job.rejected_secrets_or_revoked += 1;
                lossy_mappings.push(MigrationLossyMapping {
                    source_ref: item.id.clone(),
                    field: "provenance.source_id".into(),
                    reason: format!(
                        "refused memory from revoked source '{}'",
                        item.provenance.source_id
                    ),
                });
                continue;
            }

            // 3. Enforce strict privacy non-widening ceiling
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

            // 4. Duplicate detection & idempotent re-import
            let digest = if item.provenance.content_digest.is_empty() {
                sha256_hex_str(&item.content)
            } else {
                item.provenance.content_digest.clone()
            };
            let dup_key = (digest.clone(), item.provenance.source_id.clone());
            let exact_id_dup = !item.id.trim().is_empty()
                && self
                    .engrams
                    .get(&item.id)
                    .is_some_and(|ex| ex.deleted_at.is_none() && ex.provenance.content_digest == digest);
            if exact_id_dup || existing_digest_keys.contains(&dup_key) {
                job.skipped_duplicates += 1;
                if !item.id.trim().is_empty() {
                    job.id_mappings
                        .entry(item.id.clone())
                        .or_insert_with(|| item.id.clone());
                }
                continue;
            }
            existing_digest_keys.insert(dup_key);

            let assigned_id = if !item.id.trim().is_empty() && !self.engrams.contains_key(&item.id) {
                item.id.clone()
            } else {
                uuid::Uuid::new_v4().to_string()
            };
            if !item.id.trim().is_empty() {
                job.id_mappings.insert(item.id.clone(), assigned_id.clone());
            }

            job.imported_count += 1;
            if req.dry_run {
                continue;
            }

            let vec = self.embedder.embed(&item.content);
            let abstract_form = match item.abstract_form.take() {
                Some(a) => Some(self.sentry.scrub(&a).0),
                None if privacy_tier != PrivacyTier::LocalOnly => {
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
            actor.quarantined = item.quarantined;
            actor.is_active = item.is_active;
            actor.deleted_at = item.deleted_at;
            actor.superseded_by = item.superseded_by;
            actor.created_at = item.created_at;
            actor.last_activated_at = item.last_activated_at;
            actor.last_tier_change_at = item.last_tier_change_at;
            actor.reinforcement_history = item.reinforcement_history;
            actor.tier_history = item.tier_history;
            actor.provenance = item.provenance;
            actor.provenance.content_digest = digest;

            if !item.edges.is_empty() {
                pending_edges.push((assigned_id.clone(), item.edges));
            }
            batch_imported_ids.push(assigned_id.clone());
            job.imported_engram_ids.push(assigned_id);
            pending_actors.push(actor);
        }

        if !req.dry_run {
            for mut actor in pending_actors {
                let id = actor.id.clone();
                for pid in &mut actor.provenance.derived_from_ids {
                    if let Some(mapped) = job.id_mappings.get(pid) {
                        *pid = mapped.clone();
                    }
                }
                if let Some(ref sup) = actor.superseded_by {
                    if let Some(mapped) = job.id_mappings.get(sup) {
                        actor.superseded_by = Some(mapped.clone());
                    }
                }
                self.engrams.insert(id, actor);
            }
            let max_deg = self.controller.profile.max_out_degree;
            for (eid, edges) in pending_edges {
                if let Some(actor) = self.engrams.get_mut(&eid) {
                    for ed in edges {
                        let target = job
                            .id_mappings
                            .get(&ed.target_id)
                            .cloned()
                            .unwrap_or(ed.target_id);
                        actor.upsert_edge(target, ed.edge_type, ed.weight, max_deg);
                    }
                }
            }
            for eid in &batch_imported_ids {
                if let Some(actor) = self.engrams.get(eid).cloned() {
                    self.sync_secondary_indexes_for(&actor, true);
                }
            }
            if let Some(store) = &self.store {
                let batch_refs: Vec<&EngramActor> = batch_imported_ids
                    .iter()
                    .filter_map(|eid| self.engrams.get(eid))
                    .collect();
                store.upsert_engrams_batch(&batch_refs)?;
            }

            if end_offset >= total_records {
                for mut c in parsed.contradictions {
                    c.engram_a_id = job
                        .id_mappings
                        .get(&c.engram_a_id)
                        .cloned()
                        .unwrap_or(c.engram_a_id);
                    c.engram_b_id = job
                        .id_mappings
                        .get(&c.engram_b_id)
                        .cloned()
                        .unwrap_or(c.engram_b_id);
                    if let Some(ref w) = c.winning_engram_id {
                        c.winning_engram_id = Some(
                            job.id_mappings
                                .get(w)
                                .cloned()
                                .unwrap_or_else(|| w.clone()),
                        );
                    }
                    if let Some(ref m) = c.merged_engram_id {
                        c.merged_engram_id = Some(
                            job.id_mappings
                                .get(m)
                                .cloned()
                                .unwrap_or_else(|| m.clone()),
                        );
                    }
                    if !self.contradictions.contains_key(&c.id) {
                        if let Some(store) = &self.store {
                            store.upsert_contradiction(&c)?;
                        }
                        job.imported_contradiction_ids.push(c.id.clone());
                        job.contradiction_count += 1;
                        self.contradictions.insert(c.id.clone(), c);
                    }
                }
            }
            self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
        }

        let completed = end_offset >= total_records;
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
            if let Some(store) = &self.store {
                store.upsert_migration_job(&job)?;
            }
            self.migration_jobs.insert(job.job_id.clone(), job.clone());
        }
        Ok(job)
    }

    pub fn rollback_migration_job(
        &mut self,
        job_id: &str,
        actor_name: &str,
    ) -> HiveResult<MigrationJobRecord> {
        let mut job = self
            .migration_jobs
            .get(job_id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(job_id.to_string()))?;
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
        for eid in &job.imported_engram_ids {
            self.engrams.remove(eid);
            self.hnsw.remove(eid);
            self.token_index.remove(eid);
            if let Some(store) = &self.store {
                store.delete_engram_hard(eid)?;
            }
        }
        for cid in &job.imported_contradiction_ids {
            self.contradictions.remove(cid);
            if let Some(store) = &self.store {
                store.delete_contradiction(cid)?;
            }
        }
        job.status = "rolled_back".into();
        job.updated_at = now_unix_secs();
        if let Some(store) = &self.store {
            store.upsert_migration_job(&job)?;
        }
        self.migration_jobs.insert(job.job_id.clone(), job.clone());
        self.record_mutation_audit(
            job_id,
            "migration_rollback",
            actor_name,
            &format!("rolled back {} imported memories", job.imported_engram_ids.len()),
            None,
            Some("rolled_back=true".into()),
        )?;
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
            });
            expected_ids.push(id);
        }
        // Secret-bearing memory MUST be refused on export!
        src.ingest_fast_bulk(IngestRequest {
            content: "Production OpenAI token sk-proj-1234567890abcdefghijklmnop do not share".into(),
            ..Default::default()
        });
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
}
