use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::embeddings::tokenize;
use crate::types::ConflictKind;

#[derive(Debug, Clone)]
pub struct ConflictAssessment {
    pub kind: ConflictKind,
    pub reason: String,
    pub confidence: f32,
}

impl ConflictAssessment {
    pub fn is_actionable_conflict(&self) -> bool {
        matches!(
            self.kind,
            ConflictKind::DirectContradiction | ConflictKind::TemporalSupersession
        )
    }
}

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "have", "has",
    "had", "will", "would", "should", "could", "can", "into", "onto", "over", "under", "about",
    "been", "being", "than", "then", "when", "where", "which", "while", "what", "who", "how",
    "our", "your", "their", "its", "all", "any", "each", "some", "more", "most", "very", "just",
    "only", "also", "still", "even", "such", "use", "uses", "used", "using", "set", "sets",
    "configured", "configure", "config", "setting", "default", "defaults", "service", "system",
    "team", "policy", "rule", "must", "always", "never", "not", "enabled", "disabled", "enable",
    "disable", "allow", "allowed", "deny", "denied", "forbid", "forbidden", "require", "required",
    "optional", "true", "false", "on", "off", "run", "runs", "running", "now", "previously",
    "formerly", "migrated", "upgraded", "replaced", "deprecated", "effective", "might", "possibly",
    "maybe", "perhaps", "hypothesis", "unconfirmed", "suspected", "investigating", "per", "via",
];

const SCOPE_GROUPS: &[&[&str]] = &[
    &["production", "prod"],
    &["staging", "stage"],
    &["development", "dev"],
    &["testing", "test", "qa"],
    &["local", "localhost"],
    &["canary"],
    &["sandbox"],
    &["us-east", "us-east-1", "us-east-2"],
    &["us-west", "us-west-1", "us-west-2"],
    &["eu-west", "eu-west-1", "eu-central", "eu-central-1"],
    &["ap-south", "ap-northeast", "ap-southeast"],
    &["ios"],
    &["android"],
    &["windows"],
    &["macos"],
    &["linux"],
    &["internal"],
    &["external", "public-facing"],
    &["read-replica", "replica"],
    &["primary-writer"],
    &["free-tier", "free"],
    &["enterprise-tier", "enterprise"],
    &["batch-pipeline", "batch"],
    &["realtime-pipeline", "realtime", "real-time"],
];

const HEDGING_PHRASES: &[&str] = &[
    "might ", "may be", "possibly", "perhaps", "hypothesis", "unconfirmed", "suspected",
    "suspect ", "investigating", "tbd", "to be determined", "unclear", "speculative",
    "tentative", "candidate theory", "needs verification", "not yet verified", "probably",
    "could be", "rumor", "draft proposal", "unverified", "maybe ", "allegedly", "preliminary",
    "working theory", "open question",
];

const TEMPORAL_TRANSITION_PHRASES: &[&str] = &[
    "migrated from", "migrated to", "migrated ", "upgraded from", "upgraded to", "replaced by",
    "replaced with", "replaced ", "replaces ", "supersedes", "superseded", "deprecated",
    "decommissioned", "no longer ", "previously ", "formerly ", "switched from", "switched to",
    "switched over", "moved from", "moved to", "transitioned from", "transitioned to",
    "rolled over from", "changed from", "changed to", "updated from", "updated to",
    "cut over from", "cut over to", "cutover", "as of 20", "effective 20", "starting 20",
    "starting in 20", "starting q1", "starting q2", "starting q3", "starting q4", "since 20",
    "as of q1", "as of q2", "as of q3", "as of q4", "effective q1", "effective q2",
    "effective q3", "effective q4", "since v", "starting v", "starting in v", "as of v",
    "in v2", "in v3", "in v4", "in v1.", "now uses", "now runs", "now run ", "now on ",
    "now requires", "now defaults", "has moved to", "shifted from", "retired ", "sunset ",
    "phased out",
];

const POSITIVE_POLARITY: &[&str] = &[
    "enable", "enabled", "allow", "allowed", "permit", "permitted", "require", "required",
    "mandatory", "must", "always", "enforce", "enforced", "active", "activated", "keep",
    "retain", "retained", "include", "included", "encrypt", "encrypted", "synchronous", "sync",
    "strict", "pin", "pinned", "accept", "accepted", "approve", "approved", "open", "true",
];

const NEGATIVE_POLARITY: &[&str] = &[
    "disable", "disabled", "disallow", "disallowed", "deny", "denied", "forbid", "forbidden",
    "prohibit", "prohibited", "ban", "banned", "reject", "rejected", "never", "block", "blocked",
    "inactive", "deactivated", "remove", "removed", "drop", "dropped", "omit", "omitted",
    "skip", "skipped", "avoid", "unencrypted", "plaintext", "asynchronous", "async", "optional",
    "relaxed", "unpinned", "false", "turn off", "turned off", "off",
];

const EXCLUSIVE_SLOT_GROUPS: &[(&str, &[&str])] = &[
    ("database_engine", &["postgresql", "postgres", "mysql", "sqlite", "mongodb", "dynamodb", "cockroachdb", "cassandra", "mariadb"]),
    ("analytics_warehouse", &["clickhouse", "snowflake", "redshift", "bigquery", "duckdb"]),
    ("search_engine", &["elasticsearch", "opensearch", "meilisearch", "solr", "typesense"]),
    ("message_broker", &["kafka", "rabbitmq", "sqs", "nats", "pulsar", "activemq"]),
    ("auth_mechanism", &["oauth2", "saml", "mtls", "jwt", "kerberos", "passkeys", "ldap", "session cookies", "opaque"]),
    ("signing_algorithm", &["ed25519", "rsa", "hs256", "rs256", "ecdsa"]),
    ("rpc_protocol", &["grpc", "graphql", "soap", "thrift", "json-rpc"]),
    ("serialization_format", &["protobuf", "avro", "msgpack", "cbor", "xml"]),
    ("cache_engine", &["redis", "memcached", "valkey", "dragonfly", "varnish"]),
    ("reverse_proxy", &["nginx", "envoy", "haproxy", "caddy", "traefik"]),
    ("frontend_bundler", &["webpack", "vite", "esbuild", "rollup", "parcel"]),
    ("ci_platform", &["jenkins", "github actions", "gitlab ci", "circleci", "buildkite"]),
    ("telemetry_backend", &["statsd", "opentelemetry", "jaeger", "zipkin"]),
    ("container_runtime", &["docker engine", "containerd", "cri-o", "podman"]),
    ("eviction_policy", &["lru", "lfu", "fifo"]),
    ("deploy_strategy", &["blue-green", "canary", "recreate", "rolling"]),
    ("orchestrator", &["kubernetes", "nomad", "ecs", "swarm"]),
    ("consensus_protocol", &["raft", "paxos", "crdt"]),
    ("compression_codec", &["gzip", "zstd", "lz4", "brotli", "snappy"]),
    ("hash_algorithm", &["sha256", "sha512", "blake3", "argon2", "bcrypt", "scrypt"]),
    ("cipher_suite", &["aes-256-gcm", "chacha20-poly1305", "aes-128-gcm"]),
    ("pooling_mode", &["transaction pooling", "session pooling", "statement pooling"]),
    ("lb_algorithm", &["round-robin", "least-connections", "consistent hashing"]),
    ("tls_version", &["tls 1.0", "tls 1.1", "tls 1.2", "tls 1.3"]),
    ("http_version", &["http/1.1", "http/2", "http/3"]),
    ("journal_mode", &["wal", "delete", "truncate", "persist"]),
    ("federation_mode", &["local_only", "explicit_opt_in", "mesh_enabled"]),
    ("samesite_policy", &["samesite policy must be strict", "samesite policy must be lax", "samesite policy must be none", "samesite=strict", "samesite=lax", "samesite=none"]),
    ("cloud_provider", &["aws", "gcp", "azure", "cloudflare", "digitalocean"]),
];

fn iso_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(20\d{2}-\d{2}(?:-\d{2})?|q[1-4]\s+20\d{2})\b").unwrap())
}

fn kv_param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([a-z][a-z0-9_]{1,28})\s*(?:=|:)\s*([a-z0-9_.-]{1,32})\b").unwrap()
    })
}

fn version_pair_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([a-z][a-z0-9-]{2,20})\s+v?(\d+(?:\.\d+){0,2})\b").unwrap()
    })
}

fn unit_num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([0-9]+(?:\.[0-9]+)?)\s*(ms|milliseconds?|secs?|seconds?|mins?|minutes?|hours?|hrs?|days?|weeks?|kb|mb|gb|tb|%|replicas?|workers?|threads?|connections?|retries|attempts?|hops?|shards?|partitions?|requests?|mbps|qps|rps)\b")
            .unwrap()
    })
}

fn port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bport\s*(?:=|:)?\s*(\d{2,5})\b").unwrap())
}

fn normalize_unit_family(raw_unit: &str) -> (&'static str, f64) {
    match raw_unit {
        "ms" | "millisecond" | "milliseconds" => ("duration_ms", 1.0),
        "s" | "sec" | "secs" | "second" | "seconds" => ("duration_ms", 1000.0),
        "m" | "min" | "mins" | "minute" | "minutes" => ("duration_ms", 60_000.0),
        "h" | "hr" | "hrs" | "hour" | "hours" => ("duration_ms", 3_600_000.0),
        "d" | "day" | "days" => ("duration_days", 1.0),
        "week" | "weeks" => ("duration_days", 7.0),
        "kb" => ("size_kb", 1.0),
        "mb" => ("size_kb", 1024.0),
        "gb" => ("size_kb", 1_048_576.0),
        "tb" => ("size_kb", 1_073_741_824.0),
        "%" => ("percent", 1.0),
        "replica" | "replicas" => ("replicas", 1.0),
        "worker" | "workers" | "thread" | "threads" => ("concurrency", 1.0),
        "connection" | "connections" => ("connections", 1.0),
        "retries" | "attempt" | "attempts" => ("retries", 1.0),
        "hop" | "hops" => ("hops", 1.0),
        "shard" | "shards" | "partition" | "partitions" => ("shards", 1.0),
        "qps" | "rps" | "request" | "requests" => ("rate_qps", 1.0),
        "mbps" => ("bandwidth_mbps", 1.0),
        _ => ("other", 1.0),
    }
}

fn extract_scopes(lower: &str) -> HashSet<usize> {
    let mut scopes = HashSet::new();
    let padded = format!(" {lower} ");
    for (idx, aliases) in SCOPE_GROUPS.iter().enumerate() {
        for alias in *aliases {
            let pat = format!(" {alias}");
            if padded.contains(&pat)
                && padded
                    .match_indices(alias)
                    .any(|(pos, _)| {
                        let before = padded[..pos].chars().last().unwrap_or(' ');
                        let after = padded[pos + alias.len()..].chars().next().unwrap_or(' ');
                        !before.is_ascii_alphanumeric() && !after.is_ascii_alphanumeric() && before != '-' && after != '-'
                    })
            {
                scopes.insert(idx);
                break;
            }
        }
    }
    scopes
}

fn has_word_boundary(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(pos, _)| {
        let before = haystack[..pos].chars().last().unwrap_or(' ');
        let after = haystack[pos + needle.len()..].chars().next().unwrap_or(' ');
        !before.is_ascii_alphanumeric() && !after.is_ascii_alphanumeric() && before != '_' && after != '_'
    })
}

fn meaningful_tokens(text: &str) -> HashSet<String> {
    let stop: HashSet<&str> = STOP_WORDS.iter().copied().collect();
    tokenize(text)
        .into_iter()
        .filter(|t| t.len() >= 3 && !stop.contains(t.as_str()) && !t.chars().all(|c| c.is_ascii_digit()))
        .collect()
}

fn contains_any_phrase<'a>(lower: &str, phrases: &[&'a str]) -> Option<&'a str> {
    for p in phrases {
        if lower.contains(p) {
            return Some(p);
        }
    }
    None
}

fn polarity_score(lower: &str) -> i32 {
    let mut pos = 0_i32;
    let mut neg = 0_i32;
    for w in POSITIVE_POLARITY {
        if has_word_boundary(lower, w) {
            pos += 1;
        }
    }
    for w in NEGATIVE_POLARITY {
        if has_word_boundary(lower, w) {
            neg += 1;
        }
    }
    // Explicit "not <pos>" / "do not" / "don't" / "cannot" / "without" flips polarity negative
    let explicit_neg_phrases = [
        "do not ", "don't ", "does not ", "doesn't ", "must not ", "should not ",
        "cannot ", "can't ", "will not ", "won't ", "not ", "without ",
    ];
    for p in explicit_neg_phrases {
        if lower.contains(p) {
            neg += 2;
            break;
        }
    }
    if neg > 0 && neg >= pos {
        -1
    } else if pos > 0 && neg == 0 {
        1
    } else {
        0
    }
}

fn extract_kv_params(lower: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for cap in kv_param_re().captures_iter(lower) {
        let key = cap[1].to_string();
        if matches!(
            key.as_str(),
            "in" | "on" | "at" | "by" | "as" | "of" | "to" | "for" | "up" | "is" | "be" | "or"
                | "and" | "from" | "since" | "after" | "before" | "until" | "effective" | "version"
        ) {
            continue;
        }
        out.insert(key, cap[2].to_string());
    }
    if let Some(cap) = port_re().captures(lower) {
        out.insert("port".to_string(), cap[1].to_string());
    }
    out
}

fn extract_unit_values(lower: &str) -> HashMap<&'static str, Vec<f64>> {
    let mut out: HashMap<&'static str, Vec<f64>> = HashMap::new();
    for cap in unit_num_re().captures_iter(lower) {
        if let Ok(num) = cap[1].parse::<f64>() {
            let (fam, mult) = normalize_unit_family(&cap[2]);
            if fam != "other" {
                out.entry(fam).or_default().push(num * mult);
            }
        }
    }
    out
}

fn extract_exclusive_slots(lower: &str) -> HashMap<&'static str, Vec<&'static str>> {
    let mut out: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
    for (group_name, items) in EXCLUSIVE_SLOT_GROUPS {
        let mut matched = Vec::new();
        for item in *items {
            if has_word_boundary(lower, item) {
                let canon = match *item {
                    "postgresql" => "postgres",
                    other => other,
                };
                if !matched.contains(&canon) {
                    matched.push(canon);
                }
            }
        }
        if !matched.is_empty() {
            out.insert(*group_name, matched);
        }
    }
    out
}

fn extract_dates(lower: &str) -> Vec<String> {
    iso_date_re()
        .captures_iter(lower)
        .map(|c| c[1].to_string())
        .collect()
}

/// Classifies a pair of statements into `DirectContradiction`, `TemporalSupersession`,
/// `UncertainHypothesis`, or `NoConflict` with a structured, human-auditable explanation.
pub fn classify_conflict_pair(
    text_a: &str,
    text_b: &str,
    ts_a: Option<i64>,
    ts_b: Option<i64>,
) -> ConflictAssessment {
    let la = text_a.to_ascii_lowercase();
    let lb = text_b.to_ascii_lowercase();

    // 1. Disjoint explicit scopes/environments (e.g., staging vs production, us-east vs eu-west)
    let scopes_a = extract_scopes(&la);
    let scopes_b = extract_scopes(&lb);
    if !scopes_a.is_empty() && !scopes_b.is_empty() && scopes_a.is_disjoint(&scopes_b) {
        return ConflictAssessment {
            kind: ConflictKind::NoConflict,
            reason: "disjoint explicit environment/region/platform scopes".to_string(),
            confidence: 0.92,
        };
    }

    // 2. Subject / topic anchor overlap
    let tok_a = meaningful_tokens(text_a);
    let tok_b = meaningful_tokens(text_b);
    let shared: Vec<&String> = tok_a.intersection(&tok_b).collect();
    let min_len = tok_a.len().min(tok_b.len()).max(1) as f32;
    let overlap_coeff = (shared.len() as f32) / min_len;

    let kv_a = extract_kv_params(&la);
    let kv_b = extract_kv_params(&lb);
    let shared_kv_keys: Vec<&String> = kv_a.keys().filter(|k| kv_b.contains_key(*k)).collect();

    let slots_a = extract_exclusive_slots(&la);
    let slots_b = extract_exclusive_slots(&lb);
    let shared_slot_groups: Vec<&&str> = slots_a.keys().filter(|k| slots_b.contains_key(*k)).collect();

    let temporal_cue = contains_any_phrase(&la, TEMPORAL_TRANSITION_PHRASES)
        .or_else(|| contains_any_phrase(&lb, TEMPORAL_TRANSITION_PHRASES));

    if shared.len() < 2
        && shared_kv_keys.is_empty()
        && !(shared.len() >= 1 && !shared_slot_groups.is_empty())
        && !(temporal_cue.is_some() && !shared_slot_groups.is_empty())
    {
        return ConflictAssessment {
            kind: ConflictKind::NoConflict,
            reason: "insufficient shared subject/entity overlap".to_string(),
            confidence: 0.95,
        };
    }

    // Explicit hedging / unconfirmed hypothesis on an overlapping subject is classified early
    // so speculative hypotheses are never mislabeled as settled contradictions or silently dropped.
    let hedge_a = contains_any_phrase(&la, HEDGING_PHRASES);
    let hedge_b = contains_any_phrase(&lb, HEDGING_PHRASES);
    if (hedge_a.is_some() || hedge_b.is_some()) && (shared.len() >= 2 || !shared_kv_keys.is_empty() || !shared_slot_groups.is_empty()) {
        let cue = hedge_a.or(hedge_b).unwrap_or("hedged");
        return ConflictAssessment {
            kind: ConflictKind::UncertainHypothesis,
            reason: format!("hedged/tentative claim ('{}') rather than settled contradiction", cue.trim()),
            confidence: 0.88,
        };
    }

    // Evaluate explicit temporal transition phrases BEFORE direct-contradiction numeric/slot heuristics
    // when both statements share an exclusive technology/architecture slot with distinct selections.
    if let Some(cue) = temporal_cue {
        for grp in &shared_slot_groups {
            let set_a: HashSet<&str> = slots_a[*grp].iter().copied().collect();
            let set_b: HashSet<&str> = slots_b[*grp].iter().copied().collect();
            if set_a != set_b {
                return ConflictAssessment {
                    kind: ConflictKind::TemporalSupersession,
                    reason: format!(
                        "temporal progression ('{}') supersedes prior {} selection ({:?} -> {:?})",
                        cue.trim(),
                        grp,
                        slots_a[*grp],
                        slots_b[*grp]
                    ),
                    confidence: 0.94,
                };
            }
        }
    }

    if overlap_coeff < 0.18 && shared_kv_keys.is_empty() && shared_slot_groups.is_empty() {
        return ConflictAssessment {
            kind: ConflictKind::NoConflict,
            reason: format!("low topical overlap ({overlap_coeff:.2})"),
            confidence: 0.90,
        };
    }

    // 3. Detect concrete factual / parameter / polarity / exclusive-slot / version divergence
    let mut conflict_reasons: Vec<String> = Vec::new();

    // (a) Named parameter value conflict (e.g., max_connections=50 vs max_connections=200, journal_mode=WAL vs DELETE, port 5432 vs 6432)
    for key in &shared_kv_keys {
        if kv_a[*key] != kv_b[*key] {
            conflict_reasons.push(format!(
                "conflicting parameter '{}': '{}' vs '{}'",
                key, kv_a[*key], kv_b[*key]
            ));
        }
    }

    // (a2) Product version mismatch (e.g., "postgresql 14" vs "postgresql 16", "ubuntu 22.04" vs "ubuntu 24.04")
    if shared.len() >= 2 {
        let mut ver_a: HashMap<String, String> = HashMap::new();
        for cap in version_pair_re().captures_iter(&la) {
            let k = cap[1].to_string();
            if !matches!(k.as_str(), "port" | "step" | "tier" | "page" | "line" | "effective" | "since" | "starting" | "after" | "before" | "for" | "every" | "within" | "over") {
                ver_a.insert(k, cap[2].to_string());
            }
        }
        for cap in version_pair_re().captures_iter(&lb) {
            let k = &cap[1];
            if let Some(va) = ver_a.get(k) {
                if va != &cap[2] {
                    conflict_reasons.push(format!("conflicting '{}' version: {} vs {}", k, va, &cap[2]));
                }
            }
        }
    }

    // (b) Exclusive architectural/technology slot conflict (explicit replacement/negation counts as conflict even when mentioning prior choice)
    let is_transition_pair = contains_any_phrase(&la, TEMPORAL_TRANSITION_PHRASES).is_some()
        || contains_any_phrase(&lb, TEMPORAL_TRANSITION_PHRASES).is_some();
    let has_replacement_or_negation = la.contains("instead of")
        || lb.contains("instead of")
        || la.contains("rather than")
        || lb.contains("rather than")
        || la.contains("never ")
        || lb.contains("never ")
        || la.contains("forbid")
        || lb.contains("forbid");
    for grp in &shared_slot_groups {
        let va = &slots_a[*grp];
        let vb = &slots_b[*grp];
        let set_a: HashSet<&str> = va.iter().copied().collect();
        let set_b: HashSet<&str> = vb.iter().copied().collect();
        if set_a != set_b {
            let is_subset_complementary = !is_transition_pair
                && !has_replacement_or_negation
                && (set_a.is_subset(&set_b) || set_b.is_subset(&set_a));
            if !is_subset_complementary {
                conflict_reasons.push(format!(
                    "mutually exclusive {} selection: {:?} vs {:?}",
                    grp, va, vb
                ));
            }
        }
    }

    // (c) Same-unit numeric conflict (e.g. 30s vs 5s, 90 days vs 14 days, 3 replicas vs 7 replicas)
    //     Only when statements don't merely discuss unrelated metrics and share strong subject overlap (>= 2 tokens).
    if shared.len() >= 2 {
        let units_a = extract_unit_values(&la);
        let units_b = extract_unit_values(&lb);
        for (fam, vals_a) in &units_a {
            if let Some(vals_b) = units_b.get(fam) {
                if vals_a.len() == 1 && vals_b.len() == 1 {
                    let a0 = vals_a[0];
                    let b0 = vals_b[0];
                    let rel_diff = (a0 - b0).abs() / a0.abs().max(b0.abs()).max(1e-6);
                    if rel_diff >= 0.15 {
                        conflict_reasons.push(format!(
                            "conflicting {} value: {} vs {}",
                            fam, a0, b0
                        ));
                    }
                }
            }
        }
    }

    // (d) Polarity opposition on overlapping subject
    let pol_a = polarity_score(&la);
    let pol_b = polarity_score(&lb);
    if pol_a != 0 && pol_b != 0 && pol_a != pol_b && (shared.len() >= 2 || overlap_coeff >= 0.25) {
        conflict_reasons.push("opposite assertion polarity on shared subject".to_string());
    }

    // Check explicit uncertainty / hedging FIRST when topical overlap is present
    let hedge_a = contains_any_phrase(&la, HEDGING_PHRASES);
    let hedge_b = contains_any_phrase(&lb, HEDGING_PHRASES);
    if (hedge_a.is_some() || hedge_b.is_some()) && (!conflict_reasons.is_empty() || shared.len() >= 2) {
        let cue = hedge_a.or(hedge_b).unwrap_or("hedged");
        return ConflictAssessment {
            kind: ConflictKind::UncertainHypothesis,
            reason: format!("hedged/tentative claim ('{}') rather than settled contradiction", cue.trim()),
            confidence: 0.88,
        };
    }

    if conflict_reasons.is_empty() {
        return ConflictAssessment {
            kind: ConflictKind::NoConflict,
            reason: "no polarity, parameter, or mutually exclusive choice conflict detected".to_string(),
            confidence: 0.90,
        };
    }

    // 4. Distinguish temporal supersession from true contradiction
    if let Some(cue) = contains_any_phrase(&la, TEMPORAL_TRANSITION_PHRASES)
        .or_else(|| contains_any_phrase(&lb, TEMPORAL_TRANSITION_PHRASES))
    {
        return ConflictAssessment {
            kind: ConflictKind::TemporalSupersession,
            reason: format!(
                "temporal progression ('{}') supersedes prior state ({})",
                cue.trim(),
                conflict_reasons.join("; ")
            ),
            confidence: 0.92,
        };
    }

    // Explicit distinct dates in BOTH statements (e.g. "2025-06" vs "2026-11" or "Q1 2025" vs "Q4 2026")
    let dates_a = extract_dates(&la);
    let dates_b = extract_dates(&lb);
    if !dates_a.is_empty() && !dates_b.is_empty() && dates_a != dates_b {
        return ConflictAssessment {
            kind: ConflictKind::TemporalSupersession,
            reason: format!(
                "dated chronological change ({:?} -> {:?}; {})",
                dates_a,
                dates_b,
                conflict_reasons.join("; ")
            ),
            confidence: 0.89,
        };
    }

    // Large timestamp separation (> 14 days) paired with version cues ("v1" vs "v2")
    if let (Some(ta), Some(tb)) = (ts_a, ts_b) {
        if (ta - tb).abs() > 14 * 86_400
            && (la.contains("v1") || lb.contains("v1"))
            && (la.contains("v2") || lb.contains("v2") || la.contains("v3") || lb.contains("v3"))
        {
            return ConflictAssessment {
                kind: ConflictKind::TemporalSupersession,
                reason: format!(
                    "versioned chronological evolution across timestamps ({})",
                    conflict_reasons.join("; ")
                ),
                confidence: 0.86,
            };
        }
    }

    ConflictAssessment {
        kind: ConflictKind::DirectContradiction,
        reason: conflict_reasons.join("; "),
        confidence: 0.93,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_direct_contradiction_temporal_supersession_uncertainty_and_disjoint_scopes() {
        let direct = classify_conflict_pair(
            "Production Postgres pool_size=50 is required for API gateway stability.",
            "Production Postgres pool_size=250 is required for API gateway stability.",
            None,
            None,
        );
        assert_eq!(direct.kind, ConflictKind::DirectContradiction, "{direct:?}");

        let temporal = classify_conflict_pair(
            "API gateway uses TLS 1.2 for ingress.",
            "Effective 2026-09-01, API gateway migrated from TLS 1.2 to TLS 1.3 for ingress.",
            None,
            None,
        );
        assert_eq!(temporal.kind, ConflictKind::TemporalSupersession, "{temporal:?}");

        let uncertain = classify_conflict_pair(
            "Redis cache eviction uses LRU for session tokens.",
            "Hypothesis: Redis cache eviction might switch to LFU for session tokens pending load testing.",
            None,
            None,
        );
        assert_eq!(uncertain.kind, ConflictKind::UncertainHypothesis, "{uncertain:?}");

        let disjoint_env = classify_conflict_pair(
            "Staging Postgres runs with pool_size=20 and 2 replicas.",
            "Production Postgres runs with pool_size=200 and 5 replicas.",
            None,
            None,
        );
        assert_eq!(disjoint_env.kind, ConflictKind::NoConflict, "{disjoint_env:?}");
    }
}
