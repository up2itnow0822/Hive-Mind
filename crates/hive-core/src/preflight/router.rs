use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;

use crate::blood_bridge::{BloodBridge, BloodRerankCandidate, BloodRerankWeights};
use crate::credential_guard::redact_for_serving;
use crate::node::HiveNode;
use crate::turbo_index::TurboIndex;

use super::gate::{classify_acquisition, phrase_matches_bounded, rule_applies};
pub use super::hooks_adapter::render_preflight_block;
use super::types::{
    canonical_service_slug, mcp_server_of, normalize_phrase, short_tool_name, PreflightAsset,
    PreflightPick, PreflightRouteRequest, PreflightRouteResponse, PreflightRule,
    PreflightRuleSummary, MIN_ALIAS_MATCH_LEN,
};

fn is_acquiring_intent(message: &str) -> bool {
    static ACQ_RE: OnceLock<Regex> = OnceLock::new();
    let re = ACQ_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(sign ?up|signup|create (an |a )?(new )?account|api key|token|key\b|subscribe|subscription|buy|purchase|register|rent|get (us|me) |set up|setup|need (a|an|some)|upgrade|plan\b)",
        )
        .unwrap()
    });
    re.is_match(message)
}

fn asset_search_text(asset: &PreflightAsset) -> String {
    let mut parts = vec![
        asset.name.clone(),
        asset.service.clone(),
        asset.desc.clone(),
    ];
    parts.extend(asset.aliases.iter().cloned());
    parts.extend(asset.covers.iter().cloned());
    parts.extend(asset.substitute_for.iter().cloned());
    parts.join(" ")
}

fn entity_hits(message: &str, assets: &[PreflightAsset]) -> Vec<(String, String)> {
    let msg_norm = normalize_phrase(message);
    let msg_tokens: HashSet<String> = msg_norm
        .split_whitespace()
        .map(canonical_service_slug)
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Vec::new();
    for a in assets {
        if matches!(a.kind.as_str(), "tool" | "skill") {
            continue;
        }
        let mut matched: Option<String> = None;
        if !a.service.is_empty() {
            let svc_slug = canonical_service_slug(&a.service);
            if !svc_slug.is_empty() && msg_tokens.contains(&svc_slug) {
                matched = Some(format!("service '{}'", a.service));
            }
        }
        if matched.is_none() {
            let phrases = std::iter::once(a.name.as_str())
                .chain(a.aliases.iter().map(String::as_str))
                .chain(a.covers.iter().map(String::as_str))
                .chain(a.substitute_for.iter().map(String::as_str));
            for p in phrases {
                if phrase_matches_bounded(&msg_norm, p) {
                    matched = Some(format!("mentions '{}'", normalize_phrase(p)));
                    break;
                }
            }
        }
        if let Some(why) = matched {
            out.push((a.id.clone(), why));
        }
    }
    out
}

fn build_capability_edges(
    assets: &[PreflightAsset],
    rules: &[PreflightRule],
) -> HashMap<String, Vec<String>> {
    let mut edges: HashMap<String, HashSet<String>> = HashMap::new();
    let tools: Vec<&PreflightAsset> = assets.iter().filter(|a| a.kind == "tool").collect();
    let non_tools: Vec<&PreflightAsset> = assets
        .iter()
        .filter(|a| !matches!(a.kind.as_str(), "tool" | "skill"))
        .collect();

    for a in assets.iter().filter(|a| a.kind == "skill") {
        let hay = normalize_phrase(&a.desc);
        for t in &tools {
            if phrase_matches_bounded(&hay, &t.id) || phrase_matches_bounded(&hay, &t.name) {
                edges.entry(a.id.clone()).or_default().insert(t.id.clone());
            }
        }
    }

    for a in &non_tools {
        let names: Vec<&str> = std::iter::once(a.name.as_str())
            .chain(a.aliases.iter().map(String::as_str))
            .chain(a.covers.iter().map(String::as_str))
            .chain(a.substitute_for.iter().map(String::as_str))
            .filter(|n| normalize_phrase(n).len() >= MIN_ALIAS_MATCH_LEN)
            .collect();
        for t in &tools {
            let td = normalize_phrase(&format!("{} {}", t.name, t.desc));
            if names.iter().any(|n| phrase_matches_bounded(&td, n)) {
                edges.entry(a.id.clone()).or_default().insert(t.id.clone());
                edges.entry(t.id.clone()).or_default().insert(a.id.clone());
            }
        }
    }

    for r in rules.iter().filter(|r| r.enabled) {
        if let Some(call) = r.check.call.as_deref().filter(|s| !s.is_empty()) {
            for t in &tools {
                if t.id == call || short_tool_name(&t.id) == call {
                    edges
                        .entry(format!("rule:{}", r.id))
                        .or_default()
                        .insert(t.id.clone());
                }
            }
        }
    }

    edges
        .into_iter()
        .map(|(k, v)| {
            let mut list: Vec<String> = v.into_iter().collect();
            list.sort();
            (k, list)
        })
        .collect()
}

fn tool_family_siblings(tool_id: &str, assets: &[PreflightAsset]) -> Vec<String> {
    let key_of = |id: &str| -> String {
        let srv = mcp_server_of(id).unwrap_or("");
        let short = short_tool_name(id);
        let prefix = short.split('_').next().unwrap_or(short);
        format!("{srv}|{prefix}")
    };
    let my_key = key_of(tool_id);
    let mut fam: Vec<String> = assets
        .iter()
        .filter(|a| a.kind == "tool" && a.id != tool_id && key_of(&a.id) == my_key)
        .map(|a| a.id.clone())
        .collect();
    fam.sort();
    if fam.len() <= 5 {
        fam
    } else {
        Vec::new()
    }
}

fn hybrid_rank_assets(
    node: &HiveNode,
    blood: &BloodBridge,
    tenant_id: &str,
    message: &str,
    assets: &[PreflightAsset],
) -> (Vec<String>, &'static str) {
    if assets.is_empty() {
        return (Vec::new(), "rust");
    }
    let dim = node.embedder.dim();
    let mut idx = TurboIndex::new(dim);
    let q_vec = node.embedder.embed_query(message);

    for a in assets {
        let text = asset_search_text(a);
        let emb = node.embedder.embed(&text);
        let mut tags = a.aliases.clone();
        tags.extend(a.covers.iter().cloned());
        tags.extend(a.substitute_for.iter().cloned());
        idx.upsert(&a.id, tenant_id, &text, &tags, &emb);
    }

    let bm25_hits = idx.search_bm25_plus(message, Some(tenant_id), 40);
    let vec_hits = idx.search_vector(&q_vec, Some(tenant_id), 40);

    let bm25_map: HashMap<String, f32> = bm25_hits
        .iter()
        .map(|(id, s)| (id.clone(), *s as f32))
        .collect();
    let vec_map: HashMap<String, f32> = vec_hits
        .iter()
        .map(|(id, s)| (id.clone(), ((*s + 1.0) * 0.5).clamp(0.0, 1.0) as f32))
        .collect();

    let mut cand_ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for (id, _) in bm25_hits.iter().chain(vec_hits.iter()) {
        if seen.insert(id.clone()) {
            cand_ids.push(id.clone());
        }
    }
    if cand_ids.is_empty() {
        return (Vec::new(), "rust");
    }

    let n = cand_ids.len();
    let vec_scores: Vec<f32> = cand_ids
        .iter()
        .map(|id| *vec_map.get(id).unwrap_or(&0.0))
        .collect();
    let bm25_scores: Vec<f32> = cand_ids
        .iter()
        .map(|id| *bm25_map.get(id).unwrap_or(&0.0))
        .collect();
    let zeros = vec![0.0_f32; n];
    let weights: [f32; 8] = [0.45, 0.55, 0.0, 0.0, 0.0, 0.0, 0.0, 60.0];

    if let Some(ranked) = blood.ffi_hybrid_rerank_flat(
        &vec_scores,
        &bm25_scores,
        &zeros,
        &zeros,
        &zeros,
        &zeros,
        &zeros,
        &weights,
        n.min(40),
    ) {
        let ids = ranked
            .into_iter()
            .filter_map(|(i, _)| cand_ids.get(i as usize).cloned())
            .collect();
        return (ids, "blood_ffi");
    }

    let candidates: Vec<BloodRerankCandidate> = cand_ids
        .iter()
        .enumerate()
        .map(|(i, id)| BloodRerankCandidate {
            id: id.clone(),
            text: String::new(),
            bm25_score: bm25_scores[i] as f64,
            vector_score: vec_scores[i] as f64,
            vec_f64: Vec::new(),
            vec_i8: Vec::new(),
            vec_bin: Vec::new(),
            pheromone: 0.0,
            tier: "short".to_string(),
            age_secs: 0.0,
            graph_hops: 0,
        })
        .collect();
    let (hits, eng) = blood.rerank(
        message,
        &[],
        &[],
        &[],
        dim as u64,
        n.min(40),
        &BloodRerankWeights::default(),
        &candidates,
        true,
    );
    let ids = hits.into_iter().map(|h| h.id).collect();
    (
        ids,
        if eng == "blood" {
            "blood_ndjson"
        } else {
            "rust"
        },
    )
}

struct PickSet<'a> {
    by_id: HashMap<&'a str, &'a PreflightAsset>,
    picks: Vec<PreflightPick>,
    seen: HashSet<String>,
}

impl<'a> PickSet<'a> {
    fn new(assets: &'a [PreflightAsset]) -> Self {
        Self {
            by_id: assets.iter().map(|a| (a.id.as_str(), a)).collect(),
            picks: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn push(&mut self, id: &str, why: String) {
        if self.seen.contains(id) {
            return;
        }
        if let Some(a) = self.by_id.get(id) {
            self.seen.insert(id.to_string());
            self.picks.push(PreflightPick {
                id: a.id.clone(),
                kind: a.kind.clone(),
                line: redact_for_serving(&a.display_line()),
                why,
            });
        }
    }
}

pub fn route_preflight_items(
    node: &HiveNode,
    blood: &BloodBridge,
    tenant_id: &str,
    assets: &[PreflightAsset],
    rules: &[PreflightRule],
    req: &PreflightRouteRequest,
    turn_sha256: String,
) -> PreflightRouteResponse {
    let t0 = Instant::now();
    let budget = req.budget.clamp(1, 32);
    let edges = build_capability_edges(assets, rules);
    let mut ps = PickSet::new(assets);

    for (id, why) in entity_hits(&req.message, assets) {
        ps.push(&id, why);
    }

    let (ranked_ids, engine) = hybrid_rank_assets(node, blood, tenant_id, &req.message, assets);
    let (mut q_tool, mut q_skill, mut q_asset) = (0usize, 0usize, 0usize);
    for id in ranked_ids {
        let Some(kind) = ps.by_id.get(id.as_str()).map(|a| a.kind.as_str()) else {
            continue;
        };
        let quota_ok = match kind {
            "tool" if q_tool < 4 => {
                q_tool += 1;
                true
            }
            "skill" if q_skill < 2 => {
                q_skill += 1;
                true
            }
            k if k != "tool" && k != "skill" && q_asset < 3 => {
                q_asset += 1;
                true
            }
            _ => false,
        };
        if quota_ok {
            ps.push(&id, "matches request (hybrid)".into());
        }
    }

    let seed_ids: Vec<String> = ps.picks.iter().map(|p| p.id.clone()).collect();
    for id in &seed_ids {
        if let Some(nbs) = edges.get(id) {
            for nb in nbs {
                ps.push(nb, format!("linked to {id}"));
            }
        }
        let vault_note = ps.by_id.get(id.as_str()).and_then(|a| {
            if a.kind == "account"
                && !a.key_ref.is_empty()
                && ps.by_id.contains_key("vault_get_secret_ref")
            {
                Some(format!("reads vault key_ref for {}", a.name))
            } else {
                None
            }
        });
        if let Some(note) = vault_note {
            ps.push("vault_get_secret_ref", note);
        }
    }

    let tool_seeds: Vec<String> = ps
        .picks
        .iter()
        .filter(|p| p.kind == "tool")
        .take(3)
        .map(|p| p.id.clone())
        .collect();
    for tid in tool_seeds {
        for sib in tool_family_siblings(&tid, assets) {
            ps.push(&sib, format!("same tool family as {tid}"));
        }
    }

    let picked_tools: Vec<String> = ps
        .picks
        .iter()
        .filter(|p| p.kind == "tool")
        .map(|p| p.id.clone())
        .collect();
    let acquiring = is_acquiring_intent(&req.message);
    let mut active_rules: Vec<PreflightRuleSummary> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();

    for r in rules.iter().filter(|r| r.enabled) {
        let governs_picked = picked_tools
            .iter()
            .any(|tid| rule_applies(&r.applies_to, short_tool_name(tid), tid));
        let governs_acq = acquiring
            && (r.check.require.as_deref() == Some("spend_approval")
                || r.applies_to
                    .iter()
                    .any(|p| !classify_acquisition(p.trim_matches('*')).is_empty()));
        if (governs_picked || governs_acq) && seen_rules.insert(r.id.clone()) {
            active_rules.push(PreflightRuleSummary {
                id: r.id.clone(),
                text: redact_for_serving(&r.text),
                applies_to: r.applies_to.clone(),
                fail_closed: r.fail_closed,
            });
            if let Some(nbs) = edges.get(&format!("rule:{}", r.id)) {
                for nb in nbs {
                    ps.push(nb, format!("required by rule {}", r.id));
                }
            }
        }
    }

    ps.picks.truncate(budget);
    let block = render_preflight_block(&ps.picks, &active_rules);

    PreflightRouteResponse {
        session_id: req.session_id.clone(),
        turn_sha256,
        engine: engine.to_string(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        picks: ps.picks,
        rules: active_rules,
        block,
    }
}
