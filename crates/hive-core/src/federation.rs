use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::embeddings::cosine_f32;
use crate::engram::default_federated_policy;
use crate::security::{ImmuneRegistry, PrivacySentry};
use crate::types::{
    CoarseRoutingManifest, ContradictionAlert, PolicyUpdatePacket, RecallBid, FEATURE_DIM,
};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregationStrategy {
    DpFedAvg,
    TrimmedMean { trim_ratio: f32 },
    MultiKrum { f_byzantine: usize },
    Gossip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlRoundResult {
    pub round: u64,
    pub participants: usize,
    pub accepted_nodes: Vec<String>,
    pub rejected_outliers: Vec<String>,
    pub new_theta: [f32; FEATURE_DIM],
}

/// Track-B Federated Procedural Skill (FAO/FICAL-style) promoted only after multi-node quorum.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedSkillProposal {
    pub skill_key: String,
    pub scrubbed_procedure: String,
    pub tags: Vec<String>,
    pub attesting_nodes: Vec<String>,
    pub approved: bool,
}

/// Byzantine-robust Federated Learning coordinator supporting DP-FedAvg, Trimmed Mean,
/// Multi-Krum, serverless Gossip, and Track-B Quorum Skill Distillation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedLearningAggregator {
    pub round: u64,
    pub global_theta: [f32; FEATURE_DIM],
    pub learning_rate: f32,
    pub strategy: AggregationStrategy,
    pub skill_quorum: usize,
    pub skill_pool: HashMap<String, FederatedSkillProposal>,
}

impl Default for FederatedLearningAggregator {
    fn default() -> Self {
        Self {
            round: 0,
            global_theta: default_federated_policy(),
            learning_rate: 0.45,
            strategy: AggregationStrategy::TrimmedMean { trim_ratio: 0.25 },
            skill_quorum: 2,
            skill_pool: HashMap::new(),
        }
    }
}

impl FederatedLearningAggregator {
    pub fn with_strategy(strategy: AggregationStrategy) -> Self {
        Self {
            strategy,
            ..Self::default()
        }
    }

    /// Aggregates DP-protected policy deltas from participating nodes while rejecting outliers.
    pub fn aggregate_round(&mut self, updates: &[PolicyUpdatePacket]) -> FlRoundResult {
        if updates.is_empty() {
            return FlRoundResult {
                round: self.round,
                participants: 0,
                accepted_nodes: Vec::new(),
                rejected_outliers: Vec::new(),
                new_theta: self.global_theta,
            };
        }

        let (agg_delta, accepted, rejected) = match self.strategy {
            AggregationStrategy::DpFedAvg | AggregationStrategy::Gossip => {
                let mut sum = [0.0_f32; FEATURE_DIM];
                let mut total_w = 0.0_f32;
                let mut acc = Vec::new();
                for u in updates {
                    let w = (u.sample_count.max(1) as f32).min(100.0);
                    for i in 0..FEATURE_DIM {
                        sum[i] += u.delta_theta[i] * w;
                    }
                    total_w += w;
                    acc.push(u.node_id.clone());
                }
                for v in &mut sum {
                    *v /= total_w.max(1.0);
                }
                (sum, acc, Vec::new())
            }
            AggregationStrategy::TrimmedMean { trim_ratio } => {
                let n = updates.len();
                let trim = ((n as f32) * trim_ratio.clamp(0.0, 0.4)).floor() as usize;
                let mut agg = [0.0_f32; FEATURE_DIM];

                // Compute coordinate-wise median first to identify whole-vector Byzantine outliers
                let mut medians = [0.0_f32; FEATURE_DIM];
                for dim in 0..FEATURE_DIM {
                    let mut vals: Vec<f32> = updates.iter().map(|u| u.delta_theta[dim]).collect();
                    vals.sort_by(|a, b| a.total_cmp(b));
                    medians[dim] = vals[vals.len() / 2];
                    let start = trim.min(vals.len().saturating_sub(1));
                    let end = vals.len().saturating_sub(trim).max(start + 1);
                    let slice = &vals[start..end];
                    agg[dim] = slice.iter().sum::<f32>() / (slice.len() as f32);
                }

                // Flag nodes whose L2 distance to median exceeds 3x median distance
                let dists: Vec<(usize, f32)> = updates
                    .iter()
                    .enumerate()
                    .map(|(i, u)| (i, l2_dist(&u.delta_theta, &medians)))
                    .collect();
                let mut sorted_d: Vec<f32> = dists.iter().map(|(_, d)| *d).collect();
                sorted_d.sort_by(|a, b| a.total_cmp(b));
                let med_dist = sorted_d[sorted_d.len() / 2].max(0.15);
                let mut accepted = Vec::new();
                let mut rejected = Vec::new();
                for (i, d) in dists {
                    if d > med_dist * 3.0 {
                        rejected.push(updates[i].node_id.clone());
                    } else {
                        accepted.push(updates[i].node_id.clone());
                    }
                }
                (agg, accepted, rejected)
            }
            AggregationStrategy::MultiKrum { f_byzantine } => {
                let n = updates.len();
                let keep_neighbors = n.saturating_sub(f_byzantine + 2).max(1);
                let mut scores: Vec<(usize, f32)> = (0..n)
                    .map(|i| {
                        let mut ds: Vec<f32> = (0..n)
                            .filter(|&j| j != i)
                            .map(|j| l2_dist_sq(&updates[i].delta_theta, &updates[j].delta_theta))
                            .collect();
                        ds.sort_by(|a, b| a.total_cmp(b));
                        let s: f32 = ds.into_iter().take(keep_neighbors).sum();
                        (i, s)
                    })
                    .collect();
                scores.sort_by(|a, b| a.1.total_cmp(&b.1));
                let m = n.saturating_sub(f_byzantine).max(1);
                let mut agg = [0.0_f32; FEATURE_DIM];
                let mut accepted = Vec::new();
                let mut rejected = Vec::new();
                for (rank, (idx, _)) in scores.into_iter().enumerate() {
                    if rank < m {
                        for d in 0..FEATURE_DIM {
                            agg[d] += updates[idx].delta_theta[d];
                        }
                        accepted.push(updates[idx].node_id.clone());
                    } else {
                        rejected.push(updates[idx].node_id.clone());
                    }
                }
                for v in &mut agg {
                    *v /= m as f32;
                }
                (agg, accepted, rejected)
            }
        };

        self.round += 1;
        for i in 0..FEATURE_DIM {
            self.global_theta[i] =
                (self.global_theta[i] + self.learning_rate * agg_delta[i]).clamp(-5.0, 5.0);
        }

        FlRoundResult {
            round: self.round,
            participants: updates.len(),
            accepted_nodes: accepted,
            rejected_outliers: rejected,
            new_theta: self.global_theta,
        }
    }

    /// Serverless peer-to-peer Gossip averaging (no central coordinator required).
    pub fn gossip_merge(local_theta: &[f32; FEATURE_DIM], peer_theta: &[f32; FEATURE_DIM], alpha: f32) -> [f32; FEATURE_DIM] {
        let a = alpha.clamp(0.0, 0.5);
        let mut out = [0.0_f32; FEATURE_DIM];
        for i in 0..FEATURE_DIM {
            out[i] = (1.0 - a) * local_theta[i] + a * peer_theta[i];
        }
        out
    }

    /// Track-B FAO skill distillation: scrubs secrets via PrivacySentry and promotes only at quorum.
    pub fn propose_procedural_skill(
        &mut self,
        skill_key: String,
        raw_procedure: &str,
        tags: Vec<String>,
        origin_node: &str,
        sentry: &PrivacySentry,
    ) -> FederatedSkillProposal {
        let (scrubbed, _) = sentry.scrub(raw_procedure);
        let entry = self
            .skill_pool
            .entry(skill_key.clone())
            .or_insert_with(|| FederatedSkillProposal {
                skill_key,
                scrubbed_procedure: scrubbed,
                tags,
                attesting_nodes: Vec::new(),
                approved: false,
            });
        if !entry.attesting_nodes.iter().any(|n| n == origin_node) {
            entry.attesting_nodes.push(origin_node.to_string());
        }
        if entry.attesting_nodes.len() >= self.skill_quorum {
            entry.approved = true;
        }
        entry.clone()
    }
}

/// Selects top-R peer nodes to query using DP-noised coarse centroids & topic tags.
/// Never sees raw peer memories or raw per-memory embeddings.
pub fn select_routing_peers(
    query_vec: &[f32],
    query_tags: &[String],
    manifests: &[CoarseRoutingManifest],
    peer_reputation: &HashMap<String, f32>,
    immune: &ImmuneRegistry,
    fanout: usize,
) -> Vec<String> {
    let qtag_set: HashSet<String> = query_tags.iter().map(|t| t.to_ascii_lowercase()).collect();
    let mut scored: Vec<(f32, String)> = manifests
        .iter()
        .filter(|m| m.active_shareable_count > 0 && !immune.is_peer_shunned(&m.node_id))
        .map(|m| {
            let rep = peer_reputation.get(&m.node_id).copied().unwrap_or(0.65);
            if rep <= 0.05 {
                return (-1.0, m.node_id.clone());
            }
            let max_c_sim = m
                .dp_centroids
                .iter()
                .map(|c| cosine_f32(query_vec, c).max(0.0))
                .fold(0.0_f32, f32::max);
            let tag_hits = m
                .topic_tags
                .iter()
                .filter(|t| qtag_set.contains(&t.to_ascii_lowercase()))
                .count() as f32;
            let tag_score = if qtag_set.is_empty() {
                0.0
            } else {
                (tag_hits / (qtag_set.len() as f32)).clamp(0.0, 1.0)
            };
            let score = (0.7 * max_c_sim + 0.3 * tag_score) * rep;
            (score, m.node_id.clone())
        })
        .filter(|(s, _)| *s > 0.02)
        .collect();

    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored
        .into_iter()
        .take(fanout)
        .map(|(_, id)| id)
        .collect()
}

/// Trust-weighted quorum synthesizer merging local and peer recall bids with explicit
/// contradiction surfacing (local trusted memory overrides unverified remote claims).
pub fn synthesize_federated_bids(
    local_node_id: &str,
    local_bids: Vec<RecallBid>,
    remote_bids: Vec<RecallBid>,
    peer_reputation: &HashMap<String, f32>,
    top_k: usize,
) -> (Vec<RecallBid>, Vec<ContradictionAlert>) {
    let mut contradictions = Vec::new();
    let mut all_scored: Vec<(f32, RecallBid)> = Vec::new();

    // Detect simple negation/antonym contradictions between trusted local bids and external bids
    let mut suppressed_remote_ids = HashSet::new();
    for lb in &local_bids {
        for rb in &remote_bids {
            if looks_contradictory(&lb.content, &rb.content) {
                contradictions.push(ContradictionAlert {
                    winning_engram_id: lb.engram_id.clone(),
                    conflicting_engram_id: rb.engram_id.clone(),
                    winning_origin: lb.origin_node.clone(),
                    conflicting_origin: rb.origin_node.clone(),
                    reason: "local_trusted_memory_overrides_conflicting_remote_bid".into(),
                });
                suppressed_remote_ids.insert(rb.engram_id.clone());
            }
        }
    }

    for b in local_bids {
        let score = b.bid_score * 1.15; // Local trust zone preference
        all_scored.push((score, b));
    }

    // Count corroborating peers for near-identical remote insights
    let mut normalized_counts: HashMap<String, usize> = HashMap::new();
    for rb in &remote_bids {
        let key = rb
            .content
            .split_whitespace()
            .take(8)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        *normalized_counts.entry(key).or_insert(0) += 1;
    }

    for rb in remote_bids {
        if suppressed_remote_ids.contains(&rb.engram_id) {
            continue;
        }
        let rep = if rb.origin_node == local_node_id {
            1.0
        } else {
            peer_reputation.get(&rb.origin_node).copied().unwrap_or(0.65)
        };
        if rep <= 0.05 {
            continue;
        }
        let key = rb
            .content
            .split_whitespace()
            .take(8)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let corrob = normalized_counts.get(&key).copied().unwrap_or(1);
        let corrob_bonus = 1.0 + 0.15 * ((corrob.saturating_sub(1)).min(3) as f32);
        let score = rb.bid_score * rep * corrob_bonus;
        all_scored.push((score, rb));
    }

    all_scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut seen = HashSet::new();
    let mut winners = Vec::new();
    for (_, bid) in all_scored {
        if winners.len() >= top_k {
            break;
        }
        if seen.insert(bid.engram_id.clone()) {
            winners.push(bid);
        }
    }
    (winners, contradictions)
}

/// Heuristic polarity contradiction check for overlapping assertions.
pub fn looks_contradictory(a: &str, b: &str) -> bool {
    let overlap = crate::embeddings::lexical_overlap(a, b);
    if overlap < 0.35 {
        return false;
    }
    let neg_a = has_negation_polarity(a);
    let neg_b = has_negation_polarity(b);
    neg_a != neg_b
}

fn has_negation_polarity(s: &str) -> bool {
    let lower = format!(" {} ", s.to_ascii_lowercase());
    const NEG: &[&str] = &[
        " never ",
        " do not ",
        " don't ",
        " avoid ",
        " disable ",
        " disabled ",
        " deprecated ",
        " false ",
        " unsafe ",
        " forbidden ",
    ];
    NEG.iter().any(|tok| lower.contains(tok))
}

fn l2_dist_sq(a: &[f32; FEATURE_DIM], b: &[f32; FEATURE_DIM]) -> f32 {
    let mut s = 0.0_f32;
    for i in 0..FEATURE_DIM {
        let d = a[i] - b[i];
        s += d * d;
    }
    s
}

fn l2_dist(a: &[f32; FEATURE_DIM], b: &[f32; FEATURE_DIM]) -> f32 {
    l2_dist_sq(a, b).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_krum_and_trimmed_mean_reject_byzantine_poisoned_gradient() {
        let honest = [0.10_f32; FEATURE_DIM];
        let poison = [-12.0_f32; FEATURE_DIM];
        let packets = vec![
            PolicyUpdatePacket {
                node_id: "h1".into(),
                round: 1,
                sample_count: 10,
                delta_theta: honest,
                dp_epsilon: 2.0,
                signature: "s".into(),
            },
            PolicyUpdatePacket {
                node_id: "h2".into(),
                round: 1,
                sample_count: 10,
                delta_theta: [0.12_f32; FEATURE_DIM],
                dp_epsilon: 2.0,
                signature: "s".into(),
            },
            PolicyUpdatePacket {
                node_id: "h3".into(),
                round: 1,
                sample_count: 10,
                delta_theta: [0.09_f32; FEATURE_DIM],
                dp_epsilon: 2.0,
                signature: "s".into(),
            },
            PolicyUpdatePacket {
                node_id: "h4".into(),
                round: 1,
                sample_count: 10,
                delta_theta: [0.11_f32; FEATURE_DIM],
                dp_epsilon: 2.0,
                signature: "s".into(),
            },
            PolicyUpdatePacket {
                node_id: "byzantine-evil".into(),
                round: 1,
                sample_count: 100,
                delta_theta: poison,
                dp_epsilon: 2.0,
                signature: "s".into(),
            },
        ];

        let mut agg = FederatedLearningAggregator::with_strategy(
            AggregationStrategy::MultiKrum { f_byzantine: 1 },
        );
        let before = agg.global_theta[0];
        let res = agg.aggregate_round(&packets);
        assert!(res.rejected_outliers.contains(&"byzantine-evil".to_string()));
        assert!(res.new_theta[0] > before, "honest positive update preserved");

        let mut agg_tm = FederatedLearningAggregator::with_strategy(
            AggregationStrategy::TrimmedMean { trim_ratio: 0.25 },
        );
        let res_tm = agg_tm.aggregate_round(&packets);
        assert!(res_tm
            .rejected_outliers
            .contains(&"byzantine-evil".to_string()));
    }
}
