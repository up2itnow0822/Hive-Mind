use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::types::now_unix_secs;

/// Waggle Dance signal recruiting extra recall hops or follow-up foragers to a high-yield neighborhood.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaggleSignal {
    pub signal_id: String,
    pub topic_tags: Vec<String>,
    pub yield_score: f32,
    pub recommended_extra_hops: u8,
    pub recommended_extra_foragers: usize,
    pub expires_at: i64,
}

/// Stigmergic coordination field: evaporating pheromone trails, Waggle Dance board, & Quorum Sensing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StigmergyField {
    /// Directed edge pheromone strength: `(from_id, to_id) -> intensity`.
    pub edge_pheromones: HashMap<(String, String), f32>,
    /// Topic-tag pheromone strength for warm semantic routing.
    pub topic_pheromones: HashMap<String, f32>,
    /// Active Waggle Dance recruitment signals.
    pub waggle_board: Vec<WaggleSignal>,
    /// Quorum Sensing attestations: `proposal_key -> set of distinct attestor IDs`.
    pub quorum_attestations: HashMap<String, HashSet<String>>,
}

impl StigmergyField {
    pub fn deposit_edge(&mut self, from_id: &str, to_id: &str, amount: f32) {
        let entry = self
            .edge_pheromones
            .entry((from_id.to_string(), to_id.to_string()))
            .or_insert(0.0);
        *entry = (*entry + amount).clamp(0.0, 5.0);
    }

    pub fn edge_strength(&self, from_id: &str, to_id: &str) -> f32 {
        self.edge_pheromones
            .get(&(from_id.to_string(), to_id.to_string()))
            .copied()
            .unwrap_or(0.0)
    }

    pub fn deposit_topic(&mut self, tag: &str, amount: f32) {
        let key = tag.to_ascii_lowercase();
        let entry = self.topic_pheromones.entry(key).or_insert(0.0);
        *entry = (*entry + amount).clamp(0.0, 5.0);
    }

    pub fn topic_boost(&self, tags: &[String]) -> f32 {
        if tags.is_empty() {
            return 0.0;
        }
        let sum: f32 = tags
            .iter()
            .map(|t| {
                self.topic_pheromones
                    .get(&t.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0.0)
            })
            .sum();
        (sum / (tags.len() as f32 * 5.0)).clamp(0.0, 1.0)
    }

    /// Exponential pheromone evaporation: obsolete trails vanish naturally.
    pub fn evaporate(&mut self, evaporation_rate: f32) {
        let keep = (1.0 - evaporation_rate).clamp(0.0, 1.0);
        self.edge_pheromones.retain(|_, v| {
            *v *= keep;
            *v >= 0.02
        });
        self.topic_pheromones.retain(|_, v| {
            *v *= keep;
            *v >= 0.02
        });
        let now = now_unix_secs();
        self.waggle_board.retain(|s| s.expires_at > now);
    }

    /// Broadcasts a Waggle Dance recruitment signal when an unusually rich vein is discovered.
    pub fn dance(&mut self, topic_tags: Vec<String>, yield_score: f32, ttl_secs: i64) -> WaggleSignal {
        let yield_clamped = yield_score.clamp(0.0, 1.0);
        let extra_hops = if yield_clamped >= 0.85 { 1 } else { 0 };
        let extra_foragers = if yield_clamped >= 0.80 {
            4
        } else if yield_clamped >= 0.65 {
            2
        } else {
            0
        };
        let sig = WaggleSignal {
            signal_id: uuid::Uuid::new_v4().to_string(),
            topic_tags,
            yield_score: yield_clamped,
            recommended_extra_hops: extra_hops,
            recommended_extra_foragers: extra_foragers,
            expires_at: now_unix_secs() + ttl_secs.max(10),
        };
        let now = now_unix_secs();
        self.waggle_board.retain(|s| s.expires_at > now);
        if self.waggle_board.len() >= 64 {
            self.waggle_board.remove(0);
        }
        self.waggle_board.push(sig.clone());
        sig
    }

    /// Returns any active extra hop recruitment matching the query tags.
    pub fn active_hop_bonus(&self, query_tags: &[String]) -> u8 {
        let now = now_unix_secs();
        let qset: HashSet<String> = query_tags.iter().map(|s| s.to_ascii_lowercase()).collect();
        self.waggle_board
            .iter()
            .filter(|w| {
                w.expires_at > now
                    && w.topic_tags
                        .iter()
                        .any(|t| qset.contains(&t.to_ascii_lowercase()))
            })
            .map(|w| w.recommended_extra_hops)
            .max()
            .unwrap_or(0)
    }

    /// Quorum Sensing: records an independent attestation and returns `(count, quorum_reached)`.
    pub fn attest_quorum(
        &mut self,
        proposal_key: &str,
        attestor_id: &str,
        threshold: usize,
    ) -> (usize, bool) {
        let set = self
            .quorum_attestations
            .entry(proposal_key.to_string())
            .or_default();
        set.insert(attestor_id.to_string());
        let count = set.len();
        (count, count >= threshold.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pheromones_deposit_and_evaporate() {
        let mut s = StigmergyField::default();
        s.deposit_edge("a", "b", 1.0);
        assert!(s.edge_strength("a", "b") > 0.99);
        s.evaporate(0.5);
        assert!((s.edge_strength("a", "b") - 0.5).abs() < 1e-4);
        for _ in 0..10 {
            s.evaporate(0.5);
        }
        assert_eq!(s.edge_strength("a", "b"), 0.0);
    }

    #[test]
    fn quorum_requires_distinct_attestors() {
        let mut s = StigmergyField::default();
        assert_eq!(s.attest_quorum("skill:retry", "node-a", 2), (1, false));
        // Duplicate attestor does not inflate quorum
        assert_eq!(s.attest_quorum("skill:retry", "node-a", 2), (1, false));
        assert_eq!(s.attest_quorum("skill:retry", "node-b", 2), (2, true));
    }
}
