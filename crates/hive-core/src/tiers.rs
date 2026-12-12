use serde::{Deserialize, Serialize};

use crate::types::{EngramEdge, HiveError, HiveResult, MemoryTier, PrivacyTier};

/// Hysteresis-guarded policy governing autonomous tier evolution and decay half-lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierEvolutionPolicy {
    pub temp_ttl_secs: i64,
    pub short_half_life_secs: f32,
    pub medium_half_life_secs: f32,
    pub long_half_life_secs: f32,
    pub transition_cooldown_secs: i64,

    // Hysteresis promotion thresholds
    pub temp_to_short_q: f32,
    pub short_to_medium_q: f32,
    pub short_to_medium_hits: u32,
    pub medium_to_long_q: f32,
    pub medium_to_long_hits: u32,

    // Hysteresis demotion thresholds (strictly lower than promote to prevent thrashing)
    pub long_to_medium_q: f32,
    pub medium_to_short_q: f32,
    pub short_to_temp_q: f32,
}

impl Default for TierEvolutionPolicy {
    fn default() -> Self {
        Self {
            temp_ttl_secs: 3_600,             // 1 hour default TTL for Temp
            short_half_life_secs: 86_400.0,   // 1 day
            medium_half_life_secs: 604_800.0, // 7 days
            long_half_life_secs: 7_776_000.0, // 90 days
            transition_cooldown_secs: 60,
            temp_to_short_q: 0.55,
            short_to_medium_q: 0.65,
            short_to_medium_hits: 2,
            medium_to_long_q: 0.80,
            medium_to_long_hits: 4,
            long_to_medium_q: 0.45,
            medium_to_short_q: 0.38,
            short_to_temp_q: 0.28,
        }
    }
}

impl TierEvolutionPolicy {
    /// Decay rate lambda (per second) for `exp(-lambda * dt)`.
    pub fn decay_lambda(&self, tier: MemoryTier) -> f32 {
        let ln2 = std::f32::consts::LN_2;
        match tier {
            MemoryTier::Perm => 0.0,
            MemoryTier::Archived => 1.0,
            MemoryTier::Temp => ln2 / (self.temp_ttl_secs.max(60) as f32),
            MemoryTier::Short => ln2 / self.short_half_life_secs.max(60.0),
            MemoryTier::Medium => ln2 / self.medium_half_life_secs.max(60.0),
            MemoryTier::Long => ln2 / self.long_half_life_secs.max(60.0),
        }
    }

    /// Maximum outbound privacy sharing permitted for a given tier.
    pub fn max_privacy_for_tier(tier: MemoryTier) -> PrivacyTier {
        match tier {
            MemoryTier::Archived | MemoryTier::Temp | MemoryTier::Short => PrivacyTier::LocalOnly,
            MemoryTier::Medium => PrivacyTier::AbstractOnly,
            MemoryTier::Long | MemoryTier::Perm => PrivacyTier::FederatedSkill,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierSnapshot {
    pub tier: MemoryTier,
    pub tier_locked: bool,
    pub quarantined: bool,
    pub q_value: f32,
    pub access_count: u32,
    pub distinct_sessions: usize,
    pub corroboration_count: u32,
    pub importance: u8,
    pub created_at: i64,
    pub last_activated_at: i64,
    pub last_tier_change_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierTransition {
    pub from: MemoryTier,
    pub to: MemoryTier,
    pub hard_switch: bool,
    pub reason: String,
}

fn default_switch_reason() -> String {
    "api_hard_switch".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardSwitchRequest {
    pub target: MemoryTier,
    #[serde(default)]
    pub lock: bool,
    #[serde(default)]
    pub quarantine: bool,
    #[serde(default = "default_switch_reason")]
    pub reason: String,
}

impl TierEvolutionPolicy {
    /// Evaluates whether an engram should autonomously evolve up or down a tier.
    /// `Perm` and `tier_locked` engrams never autonomously evolve.
    pub fn evaluate_evolution(&self, s: &TierSnapshot, now: i64) -> Option<TierTransition> {
        if s.tier == MemoryTier::Perm || s.tier == MemoryTier::Archived || s.tier_locked {
            return None;
        }

        let idle_secs = (now - s.last_activated_at).max(0);
        let since_change = (now - s.last_tier_change_at).max(0);

        // Quarantined memories decay rapidly straight to Archived once TTL elapses.
        if s.quarantined {
            if s.tier != MemoryTier::Temp {
                return Some(TierTransition {
                    from: s.tier,
                    to: MemoryTier::Temp,
                    hard_switch: false,
                    reason: "quarantined_downgrade_to_temp".to_string(),
                });
            }
            if idle_secs >= self.temp_ttl_secs {
                return Some(TierTransition {
                    from: MemoryTier::Temp,
                    to: MemoryTier::Archived,
                    hard_switch: false,
                    reason: "quarantined_temp_expired".to_string(),
                });
            }
            return None;
        }

        // Hysteresis cooldown prevents rapid tier flapping (except Temp TTL expiration).
        if since_change < self.transition_cooldown_secs && s.tier != MemoryTier::Temp {
            return None;
        }

        match s.tier {
            MemoryTier::Temp => {
                if s.q_value >= self.temp_to_short_q
                    && (s.access_count >= 1 || s.corroboration_count >= 2)
                {
                    Some(TierTransition {
                        from: MemoryTier::Temp,
                        to: MemoryTier::Short,
                        hard_switch: false,
                        reason: "validated_temp_promoted_to_short".to_string(),
                    })
                } else if idle_secs >= self.temp_ttl_secs {
                    Some(TierTransition {
                        from: MemoryTier::Temp,
                        to: MemoryTier::Archived,
                        hard_switch: false,
                        reason: "temp_ttl_expired_apoptosis".to_string(),
                    })
                } else {
                    None
                }
            }
            MemoryTier::Short => {
                if s.q_value >= self.short_to_medium_q
                    && s.access_count >= self.short_to_medium_hits
                    && (s.distinct_sessions >= 2 || s.importance >= 7)
                {
                    Some(TierTransition {
                        from: MemoryTier::Short,
                        to: MemoryTier::Medium,
                        hard_switch: false,
                        reason: "recurring_utility_promoted_to_medium".to_string(),
                    })
                } else if s.q_value < self.short_to_temp_q
                    || (idle_secs as f32 > self.short_half_life_secs * 3.0 && s.q_value < 0.45)
                {
                    Some(TierTransition {
                        from: MemoryTier::Short,
                        to: MemoryTier::Temp,
                        hard_switch: false,
                        reason: "low_utility_or_stale_demoted_to_temp".to_string(),
                    })
                } else {
                    None
                }
            }
            MemoryTier::Medium => {
                if s.q_value >= self.medium_to_long_q
                    && (s.access_count >= self.medium_to_long_hits || s.corroboration_count >= 3)
                    && (s.distinct_sessions >= 2 || s.importance >= 8)
                {
                    Some(TierTransition {
                        from: MemoryTier::Medium,
                        to: MemoryTier::Long,
                        hard_switch: false,
                        reason: "high_stability_promoted_to_long".to_string(),
                    })
                } else if s.q_value < self.medium_to_short_q
                    || (idle_secs as f32 > self.medium_half_life_secs * 4.0 && s.q_value < 0.55)
                {
                    Some(TierTransition {
                        from: MemoryTier::Medium,
                        to: MemoryTier::Short,
                        hard_switch: false,
                        reason: "decayed_medium_demoted_to_short".to_string(),
                    })
                } else {
                    None
                }
            }
            MemoryTier::Long => {
                if s.q_value < self.long_to_medium_q {
                    Some(TierTransition {
                        from: MemoryTier::Long,
                        to: MemoryTier::Medium,
                        hard_switch: false,
                        reason: "contradicted_or_low_utility_demoted_to_medium".to_string(),
                    })
                } else {
                    None
                }
            }
            MemoryTier::Perm | MemoryTier::Archived => None,
        }
    }

    /// Validates an explicit hard switch (e.g., pin directly to `Perm` or drop directly to `Temp`).
    pub fn validate_hard_switch(
        current: MemoryTier,
        req: &HardSwitchRequest,
    ) -> HiveResult<TierTransition> {
        if req.target == MemoryTier::Perm && req.quarantine {
            return Err(HiveError::InvalidTransition(
                "cannot simultaneously quarantine and hard-switch to Perm".to_string(),
            ));
        }
        Ok(TierTransition {
            from: current,
            to: req.target,
            hard_switch: true,
            reason: if req.reason.is_empty() {
                format!("hard_switch_to_{}", req.target.as_str())
            } else {
                req.reason.clone()
            },
        })
    }
}

/// Autophagy payload recycled from a dying/archived cell into its strongest surviving neighbor.
#[derive(Debug, Clone)]
pub struct AutophagyNutrients {
    pub recipient_id: String,
    pub donated_tags: Vec<String>,
    pub donated_edges: Vec<EngramEdge>,
}

/// Plans nutrient recycling when an engram undergoes apoptosis into `Archived`.
pub fn plan_autophagy(
    dying_id: &str,
    dying_tags: &[String],
    dying_edges: &[EngramEdge],
) -> Option<AutophagyNutrients> {
    let best_neighbor = dying_edges
        .iter()
        .filter(|e| e.target_id != dying_id && e.weight >= 0.35)
        .max_by(|a, b| a.weight.total_cmp(&b.weight))?;

    let recipient_id = best_neighbor.target_id.clone();
    let donated_edges = dying_edges
        .iter()
        .filter(|e| e.target_id != recipient_id && e.target_id != dying_id && e.weight >= 0.45)
        .cloned()
        .collect();

    Some(AutophagyNutrients {
        recipient_id,
        donated_tags: dying_tags.to_vec(),
        donated_edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(tier: MemoryTier, q: f32, hits: u32, sessions: usize) -> TierSnapshot {
        TierSnapshot {
            tier,
            tier_locked: false,
            quarantined: false,
            q_value: q,
            access_count: hits,
            distinct_sessions: sessions,
            corroboration_count: 1,
            importance: 6,
            created_at: 0,
            last_activated_at: 100,
            last_tier_change_at: 0,
        }
    }

    #[test]
    fn autonomous_evolution_climbs_temp_to_long() {
        let policy = TierEvolutionPolicy::default();
        let t1 = policy
            .evaluate_evolution(&snap(MemoryTier::Temp, 0.60, 1, 1), 120)
            .unwrap();
        assert_eq!(t1.to, MemoryTier::Short);

        let t2 = policy
            .evaluate_evolution(&snap(MemoryTier::Short, 0.70, 2, 2), 200)
            .unwrap();
        assert_eq!(t2.to, MemoryTier::Medium);

        let t3 = policy
            .evaluate_evolution(&snap(MemoryTier::Medium, 0.85, 5, 3), 300)
            .unwrap();
        assert_eq!(t3.to, MemoryTier::Long);
    }

    #[test]
    fn hysteresis_prevents_oscillation_in_middle_band() {
        let policy = TierEvolutionPolicy::default();
        // Q=0.50 is below Medium promote (0.65) and above Short demote (0.28)
        assert!(policy
            .evaluate_evolution(&snap(MemoryTier::Short, 0.50, 1, 1), 200)
            .is_none());
        // Q=0.50 in Medium stays in Medium (above demote threshold 0.38)
        assert!(policy
            .evaluate_evolution(&snap(MemoryTier::Medium, 0.50, 2, 2), 200)
            .is_none());
    }

    #[test]
    fn perm_never_decays_autonomously() {
        let policy = TierEvolutionPolicy::default();
        assert_eq!(policy.decay_lambda(MemoryTier::Perm), 0.0);
        assert!(policy
            .evaluate_evolution(&snap(MemoryTier::Perm, 0.05, 0, 0), 99_999_999)
            .is_none());
    }

    #[test]
    fn hard_switch_rejects_quarantined_perm() {
        let req = HardSwitchRequest {
            target: MemoryTier::Perm,
            lock: true,
            quarantine: true,
            reason: "invalid".into(),
        };
        assert!(TierEvolutionPolicy::validate_hard_switch(MemoryTier::Short, &req).is_err());
    }
}
