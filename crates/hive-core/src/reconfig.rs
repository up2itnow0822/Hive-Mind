use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::types::SlaBudget;

/// Storage & vector pre-filter strategy chosen dynamically by the Homeostatic Controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexStrategy {
    /// Exact SIMD-friendly `f32` scan over hot Rust arena (optimal for small/medium corpora).
    ExactF32,
    /// `int8` scalar-quantized scan with exact `f32` rescore on awakened candidates (4x lighter).
    QuantizedInt8,
    /// Incremental HNSW small-world ANN graph (sub-millisecond O(log N) scaling with zero rebuild spikes).
    #[serde(alias = "hnsw_graph")]
    ClusteredPartition,
}

impl IndexStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExactF32 => "exact_f32",
            Self::QuantizedInt8 => "quantized_int8",
            Self::ClusteredPartition => "hnsw_ann",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeProfile {
    pub index_strategy: IndexStrategy,
    pub k_wake: usize,
    pub max_hops: u8,
    pub wake_threshold: f32,
    pub peer_fanout: usize,
    pub max_edges_per_hop: usize,
    pub max_out_degree: usize,
    pub pheromone_weight: f32,
}

impl Default for RuntimeProfile {
    fn default() -> Self {
        Self {
            index_strategy: IndexStrategy::ExactF32,
            k_wake: 48,
            max_hops: 2,
            wake_threshold: 0.32,
            peer_fanout: 4,
            max_edges_per_hop: 4,
            max_out_degree: 16,
            pheromone_weight: 0.35,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub latency_ms: f64,
    pub sla_target_ms: u64,
    pub woken_actors: usize,
    pub active_engrams: usize,
    pub avg_bid: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconfigDecision {
    pub profile: RuntimeProfile,
    pub rolled_back: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub samples: usize,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub avg_woken_actors: f64,
    pub reconfig_count: u64,
    pub rollback_count: u64,
    pub current_profile: RuntimeProfile,
}

/// Closed-loop adaptive controller (Homeostatic Thermoregulation) with canary/rollback guardrails.
/// Continuously reconfigures index mode, wake budgets, hop depth, and peer fanout to hit latency SLAs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeostaticController {
    pub profile: RuntimeProfile,
    last_stable_profile: RuntimeProfile,
    canary_active: bool,
    canary_baseline_p95: f64,
    canary_samples_remaining: usize,
    window: VecDeque<TelemetrySample>,
    max_window: usize,
    pub reconfig_count: u64,
    pub rollback_count: u64,
    // Corpus size breakpoints for automatic index morphing
    pub int8_threshold: usize,
    pub cluster_threshold: usize,
}

impl Default for HomeostaticController {
    fn default() -> Self {
        let p = RuntimeProfile::default();
        Self {
            profile: p.clone(),
            last_stable_profile: p,
            canary_active: false,
            canary_baseline_p95: 0.0,
            canary_samples_remaining: 0,
            window: VecDeque::with_capacity(64),
            max_window: 64,
            reconfig_count: 0,
            rollback_count: 0,
            int8_threshold: 2_000,
            cluster_threshold: 12_000,
        }
    }
}

impl HomeostaticController {
    /// Derives a per-query execution profile constrained by the caller's latency SLA.
    pub fn resolve_for_sla(&self, sla: SlaBudget) -> RuntimeProfile {
        let mut p = self.profile.clone();
        match sla {
            SlaBudget::Reflex => {
                p.k_wake = p.k_wake.min(20);
                p.max_hops = p.max_hops.min(1);
                p.peer_fanout = p.peer_fanout.min(2);
                p.wake_threshold = p.wake_threshold.max(0.42);
            }
            SlaBudget::Standard => {}
            SlaBudget::Deep => {
                p.k_wake = (p.k_wake * 2).min(160);
                p.max_hops = 2;
                p.peer_fanout = (p.peer_fanout + 2).min(8);
                p.wake_threshold = (p.wake_threshold - 0.06).max(0.20);
            }
            SlaBudget::CustomMs(ms) if ms <= 15 => {
                p.k_wake = p.k_wake.min(24);
                p.max_hops = p.max_hops.min(1);
            }
            SlaBudget::CustomMs(_) => {}
        }
        p
    }

    /// Records a recall telemetry sample and reconfigures parameters if SLA or scale shifts.
    pub fn observe_and_reconfigure(
        &mut self,
        sample: TelemetrySample,
    ) -> Option<ReconfigDecision> {
        let active = sample.active_engrams;
        let target_ms = sample.sla_target_ms as f64;
        if self.window.len() >= self.max_window {
            self.window.pop_front();
        }
        self.window.push_back(sample);

        // 1. Structural corpus-scale index morphing (immediate, deterministic)
        let desired_index = if active >= self.cluster_threshold {
            IndexStrategy::ClusteredPartition
        } else if active >= self.int8_threshold {
            IndexStrategy::QuantizedInt8
        } else {
            IndexStrategy::ExactF32
        };

        if desired_index != self.profile.index_strategy {
            self.last_stable_profile = self.profile.clone();
            self.profile.index_strategy = desired_index;
            self.reconfig_count += 1;
            return Some(ReconfigDecision {
                profile: self.profile.clone(),
                rolled_back: false,
                reason: format!(
                    "auto_index_morph_to_{}_at_{active}_engrams",
                    desired_index.as_str()
                ),
            });
        }

        if self.window.len() < 4 {
            return None;
        }

        let p95 = self.p95_latency();
        // Normalize latency by each sample's own SLA target so mixed Reflex/Standard/Deep workloads
        // never contaminate one another's homeostatic thresholds.
        let p95_ratio = self.p95_sla_ratio();

        // 2. Canary verification & automatic rollback guardrail
        if self.canary_active {
            self.canary_samples_remaining = self.canary_samples_remaining.saturating_sub(1);
            if self.canary_samples_remaining == 0 {
                self.canary_active = false;
                if p95_ratio > self.canary_baseline_p95 * 1.25 && p95_ratio > 0.9 {
                    self.profile = self.last_stable_profile.clone();
                    self.rollback_count += 1;
                    return Some(ReconfigDecision {
                        profile: self.profile.clone(),
                        rolled_back: true,
                        reason: format!(
                            "canary_rollback_p95_{p95:.2}ms_ratio_{p95_ratio:.2}_exceeded_baseline_{:.2}",
                            self.canary_baseline_p95
                        ),
                    });
                } else {
                    self.last_stable_profile = self.profile.clone();
                }
            }
            return None;
        }

        // 3. Closed-loop SLA homeostasis (shed load if hot, expand depth if plenty of headroom)
        if p95_ratio > 0.85 {
            self.begin_canary(p95_ratio);
            self.profile.k_wake = ((self.profile.k_wake as f32 * 0.75) as usize).max(16);
            self.profile.wake_threshold = (self.profile.wake_threshold + 0.05).min(0.65);
            if p95_ratio > 1.25 && self.profile.max_hops > 1 {
                self.profile.max_hops -= 1;
            }
            self.reconfig_count += 1;
            return Some(ReconfigDecision {
                profile: self.profile.clone(),
                rolled_back: false,
                reason: format!(
                    "sla_load_shed_p95_{p95:.2}ms_target_{target_ms:.0}ms"
                ),
            });
        } else if p95_ratio < 0.25 && self.profile.k_wake < 96 {
            self.begin_canary(p95_ratio);
            self.profile.k_wake = (self.profile.k_wake + 12).min(96);
            self.profile.wake_threshold = (self.profile.wake_threshold - 0.03).max(0.24);
            self.profile.max_hops = 2;
            self.reconfig_count += 1;
            return Some(ReconfigDecision {
                profile: self.profile.clone(),
                rolled_back: false,
                reason: format!(
                    "sla_headroom_expand_p95_{p95:.2}ms_target_{target_ms:.0}ms"
                ),
            });
        }

        None
    }

    fn begin_canary(&mut self, baseline_ratio: f64) {
        self.last_stable_profile = self.profile.clone();
        self.canary_active = true;
        self.canary_baseline_p95 = baseline_ratio.max(0.01);
        self.canary_samples_remaining = 4;
    }

    fn p95_sla_ratio(&self) -> f64 {
        if self.window.is_empty() {
            return 0.0;
        }
        let mut ratios: Vec<f64> = self
            .window
            .iter()
            .map(|s| s.latency_ms / (s.sla_target_ms.max(1) as f64))
            .collect();
        ratios.sort_by(|a, b| a.total_cmp(b));
        let idx = (((ratios.len() - 1) as f64) * 0.95).round() as usize;
        ratios[idx.min(ratios.len() - 1)]
    }

    pub fn p50_latency(&self) -> f64 {
        self.percentile_latency(0.50)
    }

    pub fn p95_latency(&self) -> f64 {
        self.percentile_latency(0.95)
    }

    fn percentile_latency(&self, p: f64) -> f64 {
        if self.window.is_empty() {
            return 0.0;
        }
        let mut vals: Vec<f64> = self.window.iter().map(|s| s.latency_ms).collect();
        vals.sort_by(|a, b| a.total_cmp(b));
        let idx = (((vals.len() - 1) as f64) * p).round() as usize;
        vals[idx.min(vals.len() - 1)]
    }

    pub fn summary(&self) -> TelemetrySummary {
        let avg_woken = if self.window.is_empty() {
            0.0
        } else {
            self.window.iter().map(|s| s.woken_actors as f64).sum::<f64>()
                / (self.window.len() as f64)
        };
        TelemetrySummary {
            samples: self.window.len(),
            p50_latency_ms: self.p50_latency(),
            p95_latency_ms: self.p95_latency(),
            avg_woken_actors: avg_woken,
            reconfig_count: self.reconfig_count,
            rollback_count: self.rollback_count,
            current_profile: self.profile.clone(),
        }
    }
}

/// Mitosis/Budding recommendation when a single hive grows large with orthogonal domains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitosisProposal {
    pub should_split: bool,
    pub total_active: usize,
    pub cluster_a_tags: Vec<String>,
    pub cluster_b_tags: Vec<String>,
    pub cross_cluster_edge_ratio: f32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_morphs_index_strategy_with_corpus_scale() {
        let mut ctrl = HomeostaticController::default();
        assert_eq!(ctrl.profile.index_strategy, IndexStrategy::ExactF32);

        let d1 = ctrl.observe_and_reconfigure(TelemetrySample {
            latency_ms: 4.0,
            sla_target_ms: 50,
            woken_actors: 48,
            active_engrams: 2_500,
            avg_bid: 0.6,
        });
        assert_eq!(d1.unwrap().profile.index_strategy, IndexStrategy::QuantizedInt8);

        let d2 = ctrl.observe_and_reconfigure(TelemetrySample {
            latency_ms: 9.0,
            sla_target_ms: 50,
            woken_actors: 48,
            active_engrams: 15_000,
            avg_bid: 0.6,
        });
        assert_eq!(
            d2.unwrap().profile.index_strategy,
            IndexStrategy::ClusteredPartition
        );
    }

    #[test]
    fn canary_rolls_back_when_latency_regresses() {
        let mut ctrl = HomeostaticController::default();
        // Low latency triggers headroom expansion (enters canary)
        let mut expanded = false;
        for _ in 0..5 {
            if let Some(d) = ctrl.observe_and_reconfigure(TelemetrySample {
                latency_ms: 2.0,
                sla_target_ms: 50,
                woken_actors: 48,
                active_engrams: 500,
                avg_bid: 0.6,
            }) {
                assert!(!d.rolled_back);
                expanded = true;
            }
        }
        assert!(expanded);
        let k_expanded = ctrl.profile.k_wake;
        assert!(k_expanded > 48);

        // Synthetic latency spike during canary causes automatic rollback back to 48
        let mut rolled = false;
        for _ in 0..4 {
            if let Some(d) = ctrl.observe_and_reconfigure(TelemetrySample {
                latency_ms: 80.0,
                sla_target_ms: 50,
                woken_actors: k_expanded,
                active_engrams: 500,
                avg_bid: 0.6,
            }) {
                if d.rolled_back {
                    rolled = true;
                    assert_eq!(ctrl.profile.k_wake, 48);
                    break;
                }
            }
        }
        assert!(rolled);
        assert_eq!(ctrl.rollback_count, 1);

        // Sustained 80ms latency after rollback then triggers SLA load-shedding (< 48)
        let shed = ctrl.observe_and_reconfigure(TelemetrySample {
            latency_ms: 80.0,
            sla_target_ms: 50,
            woken_actors: 48,
            active_engrams: 500,
            avg_bid: 0.6,
        });
        assert!(shed.is_some());
        assert!(ctrl.profile.k_wake < 48);
    }
}
