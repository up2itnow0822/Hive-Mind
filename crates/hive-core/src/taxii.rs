use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::security::PrivacySentry;
use crate::types::{HiveResult, TlpMarking};
use crate::vaccine::{export_stix21_bundle, validate_public_export_gates, QuickFixAction, VaccinePackage};

/// Configuration for pushing a verified STIX 2.1 bundle to a TAXII 2.1 server collection
/// (e.g., CISA AIS, national CERTs, ISACs, OpenCTI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxiiPushRequest {
    pub collection_objects_url: String,
    pub bearer_token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Configuration for pushing a verified defensive advisory to a MISP instance (`/events/add`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MispPushRequest {
    pub misp_base_url: String,
    pub api_key: String,
    /// MISP distribution level: 0 = org only, 1 = community, 2 = connected communities, 3 = all.
    #[serde(default = "default_misp_distribution")]
    pub distribution: u8,
}

fn default_misp_distribution() -> u8 {
    1
}

/// Wraps a verified STIX 2.1 bundle's objects in a TAXII 2.1 `envelope` media object
/// (`application/taxii+json;version=2.1`) ready for `POST /collections/{id}/objects/`.
pub fn build_taxii21_envelope(pkg: &VaccinePackage, sentry: &PrivacySentry) -> HiveResult<Value> {
    let bundle = export_stix21_bundle(pkg, sentry)?;
    let objects = bundle
        .get("objects")
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(json!({
        "more": false,
        "objects": objects
    }))
}

/// Exports a quorum-verified, human-approved, PrivacySentry-scrubbed MISP Event JSON payload
/// suitable for submission to national CERTs and community MISP threat-sharing instances.
pub fn export_misp_event(
    pkg: &VaccinePackage,
    sentry: &PrivacySentry,
    distribution: u8,
) -> HiveResult<Value> {
    validate_public_export_gates(pkg, sentry)?;
    let (clean_title, _) = sentry.scrub(&pkg.title);
    let (clean_summary, _) = sentry.scrub(&pkg.summary);

    let threat_level_id = match pkg.severity.to_ascii_uppercase().as_str() {
        "CRITICAL" | "HIGH" => "1",
        "MEDIUM" => "2",
        "LOW" => "3",
        _ => "4",
    };

    let tlp_tag = match pkg.tlp {
        TlpMarking::TlpClear => "tlp:clear",
        TlpMarking::TlpGreen => "tlp:green",
        TlpMarking::TlpAmber => "tlp:amber",
        TlpMarking::TlpRed => "tlp:red",
    };

    let mut attributes = Vec::new();
    for rule in &pkg.rules {
        attributes.push(json!({
            "type": "pattern-in-traffic",
            "category": "Payload delivery",
            "to_ids": true,
            "value": rule.pattern_regex,
            "comment": format!("HIVE Guard-Cell rule {} ({})", rule.rule_id, rule.description),
        }));
    }

    for qf in &pkg.quick_fixes {
        match qf {
            QuickFixAction::PinDependency {
                ecosystem,
                package,
                min_safe_version,
                advisory_summary,
            } => {
                let (clean_adv, _) = sentry.scrub(advisory_summary);
                attributes.push(json!({
                    "type": "comment",
                    "category": "External analysis",
                    "to_ids": false,
                    "value": format!("Quick-Fix ({ecosystem}): upgrade {package} >= {min_safe_version} — {clean_adv}"),
                }));
            }
            QuickFixAction::RevokeToolScope { scope, rationale } => {
                let (clean_rat, _) = sentry.scrub(rationale);
                attributes.push(json!({
                    "type": "comment",
                    "category": "Other",
                    "to_ids": false,
                    "value": format!("Quick-Fix: revoke agent tool scope '{scope}' — {clean_rat}"),
                }));
            }
            QuickFixAction::ConfigHardening {
                key,
                recommended_value,
                rationale,
            } => {
                let (clean_rat, _) = sentry.scrub(rationale);
                attributes.push(json!({
                    "type": "comment",
                    "category": "Other",
                    "to_ids": false,
                    "value": format!("Quick-Fix: set {key}={recommended_value} — {clean_rat}"),
                }));
            }
            _ => {}
        }
    }

    Ok(json!({
        "Event": {
            "info": format!("[HIVE MIND] {clean_title}"),
            "date": pkg.created_at.format("%Y-%m-%d").to_string(),
            "threat_level_id": threat_level_id,
            "analysis": "2",
            "distribution": distribution.min(3).to_string(),
            "published": false,
            "Tag": [
                { "name": tlp_tag },
                { "name": format!("hive:category=\"{}\"", pkg.threat_category) },
                { "name": format!("hive:quorum=\"{}\"", pkg.attesting_nodes.len()) }
            ],
            "Attribute": attributes,
            "EventReport": [{
                "name": "HIVE MIND Collective Defense Summary",
                "content": clean_summary
            }]
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::ProvenanceSigner;
    use crate::vaccine::VaccineRule;
    use chrono::Utc;

    fn approved_pkg() -> VaccinePackage {
        let s1 = ProvenanceSigner::new("node-a", b"secret-a");
        let s2 = ProvenanceSigner::new("node-b", b"secret-b");
        let mut pkg = VaccinePackage {
            vaccine_id: "vac-taxii-001".into(),
            title: "Indirect Prompt Injection Campaign".into(),
            summary: "Scrubbed alert from ops@private.example blocking exfil markers".into(),
            threat_category: "prompt-injection".into(),
            severity: "HIGH".into(),
            tlp: TlpMarking::TlpClear,
            rules: vec![VaccineRule {
                rule_id: "r-taxii-1".into(),
                description: "Matches exfil payload".into(),
                pattern_regex: r"TAXII_EXFIL_[0-9]+".into(),
            }],
            quick_fixes: vec![QuickFixAction::PinDependency {
                ecosystem: "npm".into(),
                package: "bad-parser".into(),
                min_safe_version: "2.0.1".into(),
                advisory_summary: "Upgrade parser immediately".into(),
            }],
            attesting_nodes: vec!["node-a".into(), "node-b".into()],
            attestations: vec![],
            quorum_required: 2,
            human_approved_for_public_export: true,
            created_at: Utc::now(),
            signature: String::new(),
        };
        pkg.attest_with_signer(&s1);
        pkg.attest_with_signer(&s2);
        pkg
    }

    #[test]
    fn taxii_envelope_and_misp_event_scrub_pii_and_include_tlp() {
        let sentry = PrivacySentry::default();
        let pkg = approved_pkg();

        let env = build_taxii21_envelope(&pkg, &sentry).unwrap();
        assert_eq!(env["more"], false);
        assert!(env["objects"].as_array().unwrap().len() >= 4);
        assert!(!serde_json::to_string(&env).unwrap().contains("ops@private.example"));

        let misp = export_misp_event(&pkg, &sentry, 1).unwrap();
        let misp_str = serde_json::to_string(&misp).unwrap();
        assert!(misp_str.contains("tlp:clear"));
        assert!(misp_str.contains("TAXII_EXFIL_[0-9]+"));
        assert!(!misp_str.contains("ops@private.example"));
        assert!(misp_str.contains("[REDACTED_EMAIL]"));
    }
}
