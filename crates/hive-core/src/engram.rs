use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::embeddings::{cosine_f32, lexical_overlap, QuantizedVec};
use crate::stigmergy::StigmergyField;
use crate::tiers::{HardSwitchRequest, TierEvolutionPolicy, TierSnapshot, TierTransition};
use crate::types::{
    now_unix_secs, EdgeType, EngramEdge, FeatureContribution, HiveResult, MemoryKind,
    MemoryProvenance, MemoryTier, PrivacyTier, ReinforcementRecord, ScoreBreakdown, SourceType,
    TierHistoryEntry, TrustZone, FEATURE_DIM,
};

pub const FEATURE_NAMES: [&str; FEATURE_DIM] = [
    "semantic_similarity",
    "lexical_and_tag_overlap",
    "memrl_q_utility",
    "recency_decay",
    "spreading_activation_and_stigmergy",
    "importance",
    "provenance_trust",
    "contradiction_penalty",
    "redundancy_penalty",
    "privacy_friction",
    "kind_alignment",
    "bias",
];

pub fn sha256_hex_str(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Default federated micro-policy weights over the 12 actor features.
/// Tuned as a sensible cold-start prior; refined continuously via MemRL + Federated Learning.
pub fn default_federated_policy() -> [f32; FEATURE_DIM] {
    [
        4.50,  // 0: semantic vector cosine similarity (primary relevance signal)
        2.40,  // 1: lexical / tag overlap
        1.80,  // 2: MemRL learned Q utility (relevance-gated in compute_bid)
        0.35,  // 3: recency decay (relevance-gated)
        2.35,  // 4: incoming spreading activation + stigmergy pheromone
        0.45,  // 5: normalized importance (relevance-gated)
        0.40,  // 6: provenance trust (relevance-gated)
        -1.65, // 7: contradiction penalty
        -0.55, // 8: redundancy penalty
        -0.45, // 9: cross-boundary privacy friction
        0.75,  // 10: memory kind alignment (relevance-gated when unmatched)
        -4.20, // 11: calibrated bias term (keeps bids in sensitive sigmoid band)
    ]
}

#[derive(Debug, Clone)]
pub struct ActivationMessage {
    pub from_id: String,
    pub target_id: String,
    pub energy: f32,
    pub edge_type: EdgeType,
}

#[derive(Debug, Clone)]
pub struct QueryContext<'a> {
    pub query_text: &'a str,
    pub query_vec: &'a [f32],
    pub query_qvec: &'a QuantizedVec,
    pub desired_kind: Option<MemoryKind>,
    pub query_tags: &'a [String],
    pub caller_zone: &'a TrustZone,
    pub now: i64,
}

/// Virtual Micro-Actor representing a single memory cell ("Engram").
/// Persisted compactly on disk / arena; woken on demand to bid, spread activation,
/// enforce its own privacy gate, evolve tiers, and learn from task rewards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramActor {
    pub id: String,
    pub node_id: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub tier_locked: bool,
    pub privacy_tier: PrivacyTier,
    pub content: String,
    pub abstract_form: Option<String>,
    pub tags: Vec<String>,
    pub importance: u8,
    pub embedding: Vec<f32>,
    pub quantized: QuantizedVec,

    // Learned micro-agent state
    pub q_value: f32,
    pub local_delta: [f32; FEATURE_DIM],
    pub access_count: u32,
    pub distinct_sessions: Vec<String>,
    pub corroboration_count: u32,
    pub provenance_trust: f32,
    pub provenance_sig: String,
    pub source_peer: Option<String>,

    // Lifecycle & safety state
    pub quarantined: bool,
    pub is_active: bool,
    pub created_at: i64,
    pub last_activated_at: i64,
    pub last_tier_change_at: i64,

    // Outgoing associative links (bounded out-degree via synaptic pruning)
    pub edges: Vec<EngramEdge>,

    // v1.2.0 Commercial explainability, provenance, reversible deletion & supersession state
    #[serde(default)]
    pub provenance: MemoryProvenance,
    #[serde(default)]
    pub deleted_at: Option<i64>,
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub reinforcement_history: Vec<ReinforcementRecord>,
    #[serde(default)]
    pub tier_history: Vec<TierHistoryEntry>,
    /// Local migration job ID that created and exclusively owns this engram (B10 ownership isolation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_migration_job_id: Option<String>,
    /// Multi-tenant workspace partition identifier (`"default"` in single-tenant mode) (v2.0.0 E2).
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
    /// Server-authenticated principal subject recorded at ingest (immutable; prevents `author_agent` spoofing in k>=5 analytics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested_by: Option<String>,
    /// Canonical relative path inside a synced Obsidian Markdown vault (preserves original filename on round-trip).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_rel_path: Option<String>,
    /// Optional human aliases (parsed from YAML frontmatter `aliases:`) used for `[[wikilink]]` resolution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Bi-temporal event-axis start (Unix seconds when fact became true in the world).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<i64>,
    /// Bi-temporal event-axis end (Unix seconds when fact ceased being true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<i64>,
    /// Bi-temporal record-axis start (Unix seconds when HIVE MIND recorded this belief; defaults to `created_at`).
    #[serde(default)]
    pub recorded_at: i64,
    /// Bi-temporal record-axis end (Unix seconds when invalidated/superseded in HIVE MIND).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_at: Option<i64>,
}

impl EngramActor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        node_id: String,
        kind: MemoryKind,
        tier: MemoryTier,
        privacy_tier: PrivacyTier,
        content: String,
        abstract_form: Option<String>,
        tags: Vec<String>,
        importance: u8,
        embedding: Vec<f32>,
        provenance_sig: String,
    ) -> Self {
        let now = now_unix_secs();
        let imp = importance.clamp(1, 10);
        let quantized = QuantizedVec::from_f32(&embedding);
        let effective_tier = if tier == MemoryTier::Archived {
            MemoryTier::Archived
        } else if imp == 10 {
            MemoryTier::Perm
        } else {
            tier
        };
        let tier_locked = effective_tier == MemoryTier::Perm;
        let max_priv = TierEvolutionPolicy::max_privacy_for_tier(effective_tier);
        let capped_privacy = privacy_tier.min(max_priv);
        let content_digest = sha256_hex_str(&content);
        let default_provenance = MemoryProvenance {
            source_id: format!("manual:{id}"),
            source_type: SourceType::Manual,
            source_uri: None,
            content_digest,
            revision: None,
            acquired_at: now,
            location: None,
            author_agent: "local_caller".to_string(),
            derived_from_ids: Vec::new(),
            is_inferred: false,
            revoked: false,
            revoked_at: None,
            revoked_reason: None,
            verification_status: "recorded_origin_unverified_truth".to_string(),
        };
        Self {
            id,
            node_id,
            kind,
            tier: effective_tier,
            tier_locked,
            privacy_tier: capped_privacy,
            content,
            abstract_form,
            tags,
            importance: imp,
            embedding,
            quantized,
            q_value: (0.35 + 0.05 * (imp as f32)).clamp(0.1, 0.9),
            local_delta: [0.0; FEATURE_DIM],
            access_count: 0,
            distinct_sessions: Vec::new(),
            corroboration_count: 1,
            provenance_trust: 1.0,
            provenance_sig,
            source_peer: None,
            quarantined: false,
            is_active: effective_tier != MemoryTier::Archived,
            created_at: now,
            last_activated_at: now,
            last_tier_change_at: now,
            edges: Vec::new(),
            provenance: default_provenance,
            deleted_at: None,
            superseded_by: None,
            reinforcement_history: Vec::new(),
            tier_history: vec![TierHistoryEntry {
                timestamp: now,
                from_tier: effective_tier,
                to_tier: effective_tier,
                reason: "initial_ingest".to_string(),
                actor: "system".to_string(),
                hard_switch: false,
            }],
            owner_migration_job_id: None,
            tenant_id: crate::enterprise_types::default_tenant_id(),
            ingested_by: None,
            vault_rel_path: None,
            aliases: Vec::new(),
            valid_from: None,
            valid_to: None,
            recorded_at: now,
            invalidated_at: None,
        }
    }

    pub fn effective_recorded_at(&self) -> i64 {
        if self.recorded_at > 0 { self.recorded_at } else { self.created_at }
    }

    pub fn is_valid_at(&self, as_of: Option<i64>, now: i64) -> bool {
        if self.provenance.revoked {
            return false;
        }
        if let Some(t) = as_of {
            let started = self.effective_recorded_at() <= t
                || self.valid_from.is_some_and(|vf| vf <= t);
            !self.quarantined
                && started
                && self.invalidated_at.is_none_or(|inv| t < inv)
                && self.valid_from.is_none_or(|vf| t >= vf)
                && self.valid_to.is_none_or(|vt| t < vt)
                && self.deleted_at.is_none_or(|d| t < d)
        } else {
            self.is_active
                && self.deleted_at.is_none()
                && !self.quarantined
                && self.superseded_by.is_none()
                && self.invalidated_at.is_none()
                && self.tier != MemoryTier::Archived
                && self.valid_to.is_none_or(|vt| now < vt)
        }
    }

    pub fn tier_snapshot(&self) -> TierSnapshot {
        TierSnapshot {
            tier: self.tier,
            tier_locked: self.tier_locked,
            quarantined: self.quarantined,
            q_value: self.q_value,
            access_count: self.access_count,
            distinct_sessions: self.distinct_sessions.len(),
            corroboration_count: self.corroboration_count,
            importance: self.importance,
            created_at: self.created_at,
            last_activated_at: self.last_activated_at,
            last_tier_change_at: self.last_tier_change_at,
        }
    }

    /// Evaluates the 12-dimensional micro-actor feature vector for this query.
    /// `Temp` cells use an ultra-cheap 4-feature fast path to save cycles on ephemeral scraps.
    pub fn extract_features(
        &self,
        q: &QueryContext<'_>,
        incoming_activation: f32,
        contradiction_penalty: f32,
        redundancy_penalty: f32,
        tier_policy: &TierEvolutionPolicy,
        stigmergy: &StigmergyField,
        use_quantized: bool,
    ) -> [f32; FEATURE_DIM] {
        let sim_vec = if use_quantized {
            self.quantized.dot(q.query_qvec).clamp(-1.0, 1.0)
        } else {
            cosine_f32(&self.embedding, q.query_vec)
        }
        .max(0.0);

        let dt = (q.now - self.last_activated_at).max(0) as f32;
        let lambda = tier_policy.decay_lambda(self.tier);
        let recency = (-lambda * dt).exp().clamp(0.0, 1.0);

        // Fast 4-feature path for ephemeral Temp cells
        if self.tier == MemoryTier::Temp {
            return [
                sim_vec,
                0.0,
                self.q_value,
                recency,
                incoming_activation.clamp(0.0, 1.5),
                (self.importance as f32) / 10.0,
                self.provenance_trust,
                contradiction_penalty,
                0.0,
                if q.caller_zone.is_local() { 0.0 } else { 1.0 },
                0.0,
                1.0,
            ];
        }

        let content_lex = lexical_overlap(&self.content, q.query_text);
        let tag_lex = if q.query_tags.is_empty() || self.tags.is_empty() {
            0.0
        } else {
            let hits = self
                .tags
                .iter()
                .filter(|t| {
                    q.query_tags
                        .iter()
                        .any(|qt| qt.eq_ignore_ascii_case(t.as_str()))
                })
                .count() as f32;
            (hits / (q.query_tags.len() as f32)).clamp(0.0, 1.0)
        };
        let sim_lex = if q.query_tags.is_empty() {
            content_lex.clamp(0.0, 1.0)
        } else {
            (content_lex * 0.65 + tag_lex * 0.35).clamp(0.0, 1.0)
        };
        // Gate topic pheromone strictly by strong query relevance so unrelated reinforced tags never hijack fresh queries
        let topic_pheromone = if tag_lex > 0.0 || sim_vec >= 0.35 || content_lex >= 0.25 {
            stigmergy.topic_boost(&self.tags)
        } else {
            0.0
        };
        let activation_feat = (incoming_activation + 0.25 * topic_pheromone).clamp(0.0, 1.35);
        let privacy_friction = if q.caller_zone.is_local() {
            0.0
        } else {
            match self.privacy_tier {
                PrivacyTier::LocalOnly => 1.0,
                PrivacyTier::AbstractOnly => 0.25,
                PrivacyTier::FederatedSkill => 0.05,
            }
        };
        let kind_align = match q.desired_kind {
            Some(k) if k == self.kind => 1.0,
            Some(_) => 0.0,
            None => 0.5,
        };

        [
            sim_vec,
            sim_lex,
            self.q_value.clamp(0.0, 1.0),
            recency,
            activation_feat,
            (self.importance as f32) / 10.0,
            self.provenance_trust.clamp(0.0, 1.0),
            contradiction_penalty.clamp(0.0, 1.0),
            redundancy_penalty.clamp(0.0, 1.0),
            privacy_friction,
            kind_align,
            1.0,
        ]
    }

    /// Computes this micro-agent's bid in [0, 1] using relevance-gated `(theta_fed + local_delta) . x`.
    /// Query-independent priors (Q utility, recency, importance, provenance, kind, and per-engram bias)
    /// are modulated by query relevance (`sim_vec`, `sim_lex`, or incoming causal activation) so reinforced
    /// memories from unrelated topics cannot hijack fresh queries, while still deciding rank decisively
    /// among relevant competing memories.
    pub fn compute_bid(&self, features: &[f32; FEATURE_DIM], theta_fed: &[f32; FEATURE_DIM]) -> f32 {
        if !self.is_active || self.quarantined || self.deleted_at.is_some() || self.provenance.revoked {
            return 0.0;
        }
        let relevance = (features[0] + 0.65 * features[1] + 0.75 * features[4]).clamp(0.0, 1.5);
        let rel_gate = (relevance / 0.35).clamp(0.08, 1.0);
        let mut logit = 0.0_f32;
        for i in 0..FEATURE_DIM {
            let term = match i {
                // Query-independent priors & per-engram bias are relevance-gated
                2 | 3 | 5 | 6 | 10 => (theta_fed[i] + self.local_delta[i]) * features[i] * rel_gate,
                // Global bias stays unscaled; only personalized local_delta bias is relevance-gated
                11 => (theta_fed[11] + self.local_delta[11] * rel_gate) * features[11],
                // Primary relevance, activation, contradiction, redundancy, and privacy apply directly
                _ => (theta_fed[i] + self.local_delta[i]) * features[i],
            };
            logit += term;
        }
        sigmoid(logit)
    }

    /// Computes both the exact bid score AND a structured per-feature explanation (`ScoreBreakdown`).
    pub fn compute_bid_with_breakdown(
        &self,
        features: &[f32; FEATURE_DIM],
        theta_fed: &[f32; FEATURE_DIM],
    ) -> (f32, ScoreBreakdown) {
        if !self.is_active || self.quarantined || self.deleted_at.is_some() || self.provenance.revoked {
            let reason = if self.provenance.revoked {
                "suppressed: source revoked"
            } else if self.deleted_at.is_some() {
                "suppressed: soft-deleted"
            } else if self.quarantined {
                "suppressed: quarantined"
            } else {
                "suppressed: archived/inactive"
            };
            return (
                0.0,
                ScoreBreakdown {
                    contributions: Vec::new(),
                    raw_logit: f32::NEG_INFINITY,
                    final_bid_score: 0.0,
                    relevance_gate: 0.0,
                    explanation: reason.to_string(),
                    score_context: "actual_query".to_string(),
                },
            );
        }
        let relevance = (features[0] + 0.65 * features[1] + 0.75 * features[4]).clamp(0.0, 1.5);
        let rel_gate = (relevance / 0.35).clamp(0.08, 1.0);
        let mut logit = 0.0_f32;
        let mut contributions = Vec::with_capacity(FEATURE_DIM);
        for i in 0..FEATURE_DIM {
            let eff_weight = match i {
                2 | 3 | 5 | 6 | 10 => (theta_fed[i] + self.local_delta[i]) * rel_gate,
                11 => theta_fed[11] + self.local_delta[11] * rel_gate,
                _ => theta_fed[i] + self.local_delta[i],
            };
            let term = eff_weight * features[i];
            logit += term;
            contributions.push(FeatureContribution {
                name: FEATURE_NAMES[i].to_string(),
                raw_value: features[i],
                weight: eff_weight,
                contribution: term,
            });
        }
        let score = sigmoid(logit);
        let mut drivers: Vec<&FeatureContribution> = contributions
            .iter()
            .filter(|c| c.name != "bias" && c.contribution.abs() >= 0.05)
            .collect();
        drivers.sort_by(|a, b| b.contribution.abs().total_cmp(&a.contribution.abs()));
        let top_parts: Vec<String> = drivers
            .into_iter()
            .take(4)
            .map(|c| format!("{}={:+.2}", c.name, c.contribution))
            .collect();
        let mut explanation = format!(
            "bid={:.3} (rel_gate={:.2}; Q={:.2}; tier={}): {}",
            score,
            rel_gate,
            self.q_value,
            self.tier.as_str(),
            if top_parts.is_empty() {
                "baseline_prior".to_string()
            } else {
                top_parts.join(", ")
            }
        );
        if let Some(ref sup) = self.superseded_by {
            explanation.push_str(&format!(" [superseded_by={sup}]"));
        }
        (
            score,
            ScoreBreakdown {
                contributions,
                raw_logit: logit,
                final_bid_score: score,
                relevance_gate: rel_gate,
                explanation,
                score_context: "actual_query".to_string(),
            },
        )
    }

    /// Generates outgoing spreading-activation messages weighted by edge weight,
    /// causal/refinement edge boost, and stigmergy pheromone.
    pub fn spread_activation(
        &self,
        bid_score: f32,
        damping: f32,
        pheromone_weight: f32,
        max_edges: usize,
        stigmergy: &StigmergyField,
    ) -> Vec<ActivationMessage> {
        let mut scored: Vec<(f32, &EngramEdge)> = self
            .edges
            .iter()
            .filter(|e| e.edge_type != EdgeType::Contradicts && e.weight > 0.05)
            .map(|e| {
                let pher = stigmergy.edge_strength(&self.id, &e.target_id);
                let causal_mult = match e.edge_type {
                    EdgeType::Causes | EdgeType::Refines | EdgeType::Shortcut => 1.35,
                    EdgeType::CoUseful | EdgeType::DerivedFrom => 0.75,
                    EdgeType::Associates => 0.25,
                    EdgeType::Contradicts => 0.0,
                };
                let eff = ((e.weight * causal_mult) + pheromone_weight * pher).clamp(0.0, 1.8);
                (eff, e)
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored
            .into_iter()
            .take(max_edges)
            .map(|(eff, edge)| ActivationMessage {
                from_id: self.id.clone(),
                target_id: edge.target_id.clone(),
                energy: (damping * bid_score * eff).clamp(0.0, 1.25),
                edge_type: edge.edge_type,
            })
            .collect()
    }

    /// Records recall access and updates distinct session tracking.
    pub fn record_activation(&mut self, session_id: &str, now: i64) {
        self.access_count = self.access_count.saturating_add(1);
        self.last_activated_at = now;
        if !session_id.is_empty() && !self.distinct_sessions.iter().any(|s| s == session_id) {
            self.distinct_sessions.push(session_id.to_string());
            if self.distinct_sessions.len() > 32 {
                self.distinct_sessions.remove(0);
            }
        }
    }

    /// MemRL utility + local contextual-bandit policy gradient update.
    /// Returns the raw gradient vector to accumulate for Federated Learning.
    pub fn apply_feedback(
        &mut self,
        features: &[f32; FEATURE_DIM],
        bid_score: f32,
        reward: f32,
        alpha_q: f32,
        lr_local: f32,
    ) -> [f32; FEATURE_DIM] {
        self.apply_feedback_with_context(features, bid_score, reward, alpha_q, lr_local, "default-session", "memrl_feedback")
    }

    pub fn apply_feedback_with_context(
        &mut self,
        features: &[f32; FEATURE_DIM],
        bid_score: f32,
        reward: f32,
        alpha_q: f32,
        lr_local: f32,
        session_id: &str,
        reason: &str,
    ) -> [f32; FEATURE_DIM] {
        let clamped_reward = reward.clamp(-1.0, 1.0);
        let q_before = self.q_value;
        let target = (clamped_reward + 1.0) * 0.5;
        self.q_value = (self.q_value + alpha_q * (target - self.q_value)).clamp(0.01, 0.99);
        self.reinforcement_history.push(ReinforcementRecord {
            timestamp: now_unix_secs(),
            reward: clamped_reward,
            q_before,
            q_after: self.q_value,
            session_id: session_id.to_string(),
            reason: reason.to_string(),
        });
        if self.reinforcement_history.len() > 32 {
            self.reinforcement_history.remove(0);
        }

        // Logistic regression gradient wrt weights: (y - b) * x (ascent direction)
        let err = target - bid_score.clamp(0.0, 1.0);
        let mut grad = [0.0_f32; FEATURE_DIM];
        for i in 0..FEATURE_DIM {
            grad[i] = err * features[i];
            // Personalized residual update with mild L2 pull back toward federated global policy
            self.local_delta[i] = (self.local_delta[i] * 0.98 + lr_local * grad[i]).clamp(-1.5, 1.5);
        }
        grad
    }

    /// Adds or strengthens a directed associative edge while enforcing max out-degree.
    pub fn upsert_edge(&mut self, target_id: String, edge_type: EdgeType, weight: f32, max_degree: usize) {
        if target_id == self.id {
            return;
        }
        let now = now_unix_secs();
        if let Some(existing) = self
            .edges
            .iter_mut()
            .find(|e| e.target_id == target_id && e.edge_type == edge_type)
        {
            existing.weight = (existing.weight + weight).clamp(0.0, 1.5);
            existing.updated_at = now;
        } else {
            self.edges.push(EngramEdge {
                target_id,
                edge_type,
                weight: weight.clamp(0.0, 1.5),
                updated_at: now,
                valid_from: None,
                valid_to: None,
                recorded_at: now,
                invalidated_at: None,
            });
        }
        self.prune_edges(max_degree);
    }

    /// Synaptic pruning: keeps out-degree strictly bounded (`O(1)` hop fanout).
    pub fn prune_edges(&mut self, max_degree: usize) {
        self.edges.retain(|e| e.weight >= 0.08 || e.edge_type == EdgeType::Contradicts);
        if self.edges.len() > max_degree {
            self.edges.sort_by(|a, b| {
                let pa = if a.edge_type == EdgeType::Contradicts { 10.0 } else { a.weight };
                let pb = if b.edge_type == EdgeType::Contradicts { 10.0 } else { b.weight };
                pb.total_cmp(&pa)
            });
            self.edges.truncate(max_degree);
        }
    }

    /// Applies an autonomous tier evolution step if hysteresis conditions are met.
    pub fn evolve_tier(&mut self, policy: &TierEvolutionPolicy, now: i64) -> Option<TierTransition> {
        let trans = policy.evaluate_evolution(&self.tier_snapshot(), now)?;
        self.apply_transition(&trans, false, now);
        Some(trans)
    }

    /// Executes an explicit hard switch (e.g., pin to `Perm` or quarantine to `Temp`).
    pub fn hard_switch(&mut self, req: &HardSwitchRequest, now: i64) -> HiveResult<TierTransition> {
        let trans = TierEvolutionPolicy::validate_hard_switch(self.tier, req)?;
        self.tier_locked = req.lock;
        self.quarantined = req.quarantine;
        if req.quarantine {
            self.provenance_trust = 0.0;
            self.privacy_tier = PrivacyTier::LocalOnly;
        }
        self.apply_transition(&trans, req.lock, now);
        Ok(trans)
    }

    fn apply_transition(&mut self, trans: &TierTransition, lock_override: bool, now: i64) {
        self.tier = trans.to;
        self.last_tier_change_at = now;
        if trans.to == MemoryTier::Perm {
            self.tier_locked = true;
            self.quarantined = false;
            self.is_active = true;
        } else if trans.to == MemoryTier::Archived {
            self.is_active = false;
            self.tier_locked = false;
        } else {
            self.is_active = true;
            if trans.hard_switch {
                self.tier_locked = lock_override;
            }
        }
        let max_priv = TierEvolutionPolicy::max_privacy_for_tier(self.tier);
        if self.privacy_tier > max_priv {
            self.privacy_tier = max_priv;
        }
        self.tier_history.push(TierHistoryEntry {
            timestamp: now,
            from_tier: trans.from,
            to_tier: trans.to,
            reason: trans.reason.clone(),
            actor: if trans.hard_switch { "operator" } else { "autonomous_policy" }.to_string(),
            hard_switch: trans.hard_switch,
        });
        if self.tier_history.len() > 32 {
            self.tier_history.remove(0);
        }
    }

    /// Trophallaxis: absorbs up to 3 novel context tags from a high-utility neighbor during sleep.
    pub fn trophallaxis_absorb(&mut self, neighbor_tags: &[String]) -> usize {
        let mut added = 0;
        for t in neighbor_tags {
            if added >= 3 || self.tags.len() >= 16 {
                break;
            }
            if !self.tags.iter().any(|existing| existing.eq_ignore_ascii_case(t)) {
                self.tags.push(t.clone());
                added += 1;
            }
        }
        added
    }
}

#[inline]
pub fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-20.0, 20.0)).exp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embeddings::{Embedder, LocalHashEmbedder};

    #[test]
    fn memrl_feedback_increases_future_bids_for_useful_engram() {
        let emb = LocalHashEmbedder::default();
        let text = "Use exponential backoff with jitter on HTTP 429 rate limits";
        let vec = emb.embed(text);
        let mut actor = EngramActor::new(
            "e1".into(),
            "node-a".into(),
            MemoryKind::Procedural,
            MemoryTier::Short,
            PrivacyTier::LocalOnly,
            text.into(),
            None,
            vec!["http".into(), "429".into()],
            6,
            vec,
            "sig".into(),
        );

        let qvec = emb.embed("API returning 429 rate limit retry");
        let qq = QuantizedVec::from_f32(&qvec);
        let qctx = QueryContext {
            query_text: "API returning 429 rate limit retry",
            query_vec: &qvec,
            query_qvec: &qq,
            desired_kind: Some(MemoryKind::Procedural),
            query_tags: &["429".into()],
            caller_zone: &TrustZone::Local,
            now: now_unix_secs(),
        };
        let policy = TierEvolutionPolicy::default();
        let stig = StigmergyField::default();
        let theta = default_federated_policy();

        let f_before = actor.extract_features(&qctx, 0.0, 0.0, 0.0, &policy, &stig, false);
        let b_before = actor.compute_bid(&f_before, &theta);

        for _ in 0..5 {
            let f = actor.extract_features(&qctx, 0.0, 0.0, 0.0, &policy, &stig, false);
            let b = actor.compute_bid(&f, &theta);
            actor.apply_feedback(&f, b, 1.0, 0.25, 0.15);
        }

        let f_after = actor.extract_features(&qctx, 0.0, 0.0, 0.0, &policy, &stig, false);
        let b_after = actor.compute_bid(&f_after, &theta);
        assert!(b_after > b_before + 0.05, "before={b_before} after={b_after}");
    }

    #[test]
    fn reinforced_unrelated_memory_does_not_hijack_fresh_query() {
        let emb = LocalHashEmbedder::default();
        let policy = TierEvolutionPolicy::default();
        let stig = StigmergyField::default();
        let theta = default_federated_policy();

        let unrelated_text = "Standardize JavaScript monorepo installs on pnpm with frozen lockfiles";
        let mut reinforced = EngramActor::new(
            "e-unrelated".into(),
            "node-a".into(),
            MemoryKind::Procedural,
            MemoryTier::Perm,
            PrivacyTier::LocalOnly,
            unrelated_text.into(),
            None,
            vec!["pnpm".into()],
            10,
            emb.embed(unrelated_text),
            "sig1".into(),
        );
        // Heavily reinforce the unrelated memory on its own topic
        let uvec = emb.embed("Which JavaScript package manager is standard");
        let uq = QuantizedVec::from_f32(&uvec);
        let uctx = QueryContext {
            query_text: "Which JavaScript package manager is standard",
            query_vec: &uvec,
            query_qvec: &uq,
            desired_kind: None,
            query_tags: &[],
            caller_zone: &TrustZone::Local,
            now: now_unix_secs(),
        };
        for _ in 0..5 {
            let f = reinforced.extract_features(&uctx, 0.0, 0.0, 0.0, &policy, &stig, false);
            let b = reinforced.compute_bid(&f, &theta);
            reinforced.apply_feedback(&f, b, 1.0, 0.25, 0.15);
        }

        // Fresh unreinforced memory genuinely matching a totally different query
        let relevant_text = "Postgres 16 cutover uses logical replication slot slot_ledger_v4 on port 5439";
        let relevant = EngramActor::new(
            "e-relevant".into(),
            "node-a".into(),
            MemoryKind::Fact,
            MemoryTier::Long,
            PrivacyTier::LocalOnly,
            relevant_text.into(),
            None,
            vec!["postgres".into()],
            7,
            emb.embed(relevant_text),
            "sig2".into(),
        );

        let q_text = "Which port and replication slot did Postgres 16 cutover use?";
        let qvec = emb.embed(q_text);
        let qq = QuantizedVec::from_f32(&qvec);
        let qctx = QueryContext {
            query_text: q_text,
            query_vec: &qvec,
            query_qvec: &qq,
            desired_kind: None,
            query_tags: &[],
            caller_zone: &TrustZone::Local,
            now: now_unix_secs(),
        };

        let rel_bid = relevant.compute_bid(
            &relevant.extract_features(&qctx, 0.0, 0.0, 0.0, &policy, &stig, false),
            &theta,
        );
        let unrel_bid = reinforced.compute_bid(
            &reinforced.extract_features(&qctx, 0.0, 0.0, 0.0, &policy, &stig, false),
            &theta,
        );
        assert!(
            rel_bid > unrel_bid + 0.10,
            "relevant memory ({rel_bid:.3}) must decisively outrank unrelated reinforced memory ({unrel_bid:.3})"
        );
    }
}
