use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::security::{
    compile_safe_regex, DefensiveAntibody, ImmuneRegistry, PrivacySentry, PromptInjectionGuard,
    ProvenanceSigner,
};
use crate::types::{HiveError, HiveResult, TlpMarking};

/// Declarative Guard-Cell detection rule shipped inside a Vaccine Package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaccineRule {
    pub rule_id: String,
    pub description: String,
    pub pattern_regex: String,
}

/// Safe, structured defensive remediation / quick-fix instruction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action_type", rename_all = "snake_case")]
pub enum QuickFixAction {
    AddGuardRule {
        rule_id: String,
        pattern_regex: String,
    },
    QuarantineMatchingMemories {
        tag_or_substring: String,
        reason: String,
    },
    PinDependency {
        ecosystem: String,
        package: String,
        min_safe_version: String,
        advisory_summary: String,
    },
    RevokeToolScope {
        scope: String,
        rationale: String,
    },
    ConfigHardening {
        key: String,
        recommended_value: String,
        rationale: String,
    },
}

/// Cryptographic Ed25519 quorum attestation signed by an independent sovereign HiveNode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaccineAttestation {
    pub node_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Quorum-signed remediation / update package ("Vaccine") for collective hive immunity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaccinePackage {
    pub vaccine_id: String,
    pub title: String,
    pub summary: String,
    pub threat_category: String,
    pub severity: String,
    pub tlp: TlpMarking,
    pub rules: Vec<VaccineRule>,
    pub quick_fixes: Vec<QuickFixAction>,
    pub attesting_nodes: Vec<String>,
    #[serde(default)]
    pub attestations: Vec<VaccineAttestation>,
    pub quorum_required: usize,
    pub human_approved_for_public_export: bool,
    pub created_at: DateTime<Utc>,
    pub signature: String,
}

impl VaccinePackage {
    pub fn from_antibody(
        antibody: &DefensiveAntibody,
        title: impl Into<String>,
        summary: impl Into<String>,
        quick_fixes: Vec<QuickFixAction>,
        quorum_required: usize,
        signature: String,
    ) -> Self {
        let mut rules = Vec::new();
        if !antibody.pattern_regex.is_empty() {
            rules.push(VaccineRule {
                rule_id: format!("rule-{}", antibody.antibody_id),
                description: format!("Guard rule derived from antibody {}", antibody.antibody_id),
                pattern_regex: antibody.pattern_regex.clone(),
            });
        }
        Self {
            vaccine_id: format!("vac-{}", uuid::Uuid::new_v4()),
            title: title.into(),
            summary: summary.into(),
            threat_category: antibody.threat_category.clone(),
            severity: antibody.severity.clone(),
            tlp: antibody.tlp,
            rules,
            quick_fixes,
            attesting_nodes: antibody.attesting_nodes.clone(),
            attestations: Vec::new(),
            quorum_required: quorum_required.max(1),
            human_approved_for_public_export: false,
            created_at: Utc::now(),
            signature,
        }
    }

    pub fn canonical_signing_payload(&self) -> String {
        let rule_pats: Vec<&str> = self.rules.iter().map(|r| r.pattern_regex.as_str()).collect();
        format!(
            "vaccine:{}:{}:{}:{}",
            self.vaccine_id,
            self.threat_category,
            self.tlp.stix_label(),
            rule_pats.join("|")
        )
    }

    pub fn add_attestation(&mut self, node_id: impl Into<String>) {
        let id = node_id.into();
        if !self.attesting_nodes.contains(&id) {
            self.attesting_nodes.push(id);
        }
    }

    /// Adds a verifiable Ed25519 signature attestation from `signer`.
    pub fn attest_with_signer(&mut self, signer: &ProvenanceSigner) {
        let id = signer.node_id().to_string();
        self.add_attestation(id.clone());
        let payload = self.canonical_signing_payload();
        let sig = signer.sign(&payload);
        if !self.attestations.iter().any(|a| a.node_id == id) {
            self.attestations.push(VaccineAttestation {
                node_id: id,
                public_key_hex: signer.public_key_hex().to_string(),
                signature_hex: sig.clone(),
            });
        }
        if self.signature.is_empty() {
            self.signature = sig;
        }
    }

    /// Verifies every attached Ed25519 attestation signature; returns error if any signature is forged.
    pub fn verify_attached_signatures(&self) -> Result<usize, String> {
        let payload = self.canonical_signing_payload();
        let mut verified = 0usize;
        for att in &self.attestations {
            if !ProvenanceSigner::verify_with_public_key(
                &att.public_key_hex,
                &att.node_id,
                &payload,
                &att.signature_hex,
            ) {
                return Err(format!(
                    "invalid Ed25519 attestation signature from node '{}'",
                    att.node_id
                ));
            }
            verified += 1;
        }
        Ok(verified)
    }

    pub fn has_quorum(&self) -> bool {
        self.attesting_nodes.len() >= self.quorum_required
    }
}

/// Signed emergency revocation stripping a faulty or abused Vaccine across the hive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaccineRevocation {
    pub vaccine_id: String,
    pub revoked_by: String,
    pub public_key_hex: String,
    pub reason: String,
    pub revoked_at: DateTime<Utc>,
    pub signature_hex: String,
}

impl VaccineRevocation {
    pub fn create(
        vaccine_id: impl Into<String>,
        reason: impl Into<String>,
        signer: &ProvenanceSigner,
    ) -> Self {
        let vid = vaccine_id.into();
        let rsn = reason.into();
        let payload = format!("revoke:{vid}:{rsn}");
        let sig = signer.sign(&payload);
        Self {
            vaccine_id: vid,
            revoked_by: signer.node_id().to_string(),
            public_key_hex: signer.public_key_hex().to_string(),
            reason: rsn,
            revoked_at: Utc::now(),
            signature_hex: sig,
        }
    }

    pub fn verify(&self, pinned_key: Option<&str>) -> bool {
        if let Some(expected_pk) = pinned_key {
            if expected_pk != self.public_key_hex {
                return false;
            }
        }
        let payload = format!("revoke:{}:{}", self.vaccine_id, self.reason);
        ProvenanceSigner::verify_with_public_key(
            &self.public_key_hex,
            &self.revoked_by,
            &payload,
            &self.signature_hex,
        )
    }
}

/// Sybil-resistant Web-of-Trust quorum check: ensures at least `quorum_required` distinct
/// pinned trusted peer keys cryptographically signed this VaccinePackage.
pub fn verify_web_of_trust_quorum(
    pkg: &VaccinePackage,
    trusted_keys: &HashMap<String, String>,
) -> Result<usize, String> {
    let payload = pkg.canonical_signing_payload();
    let mut trusted_signers = HashSet::new();
    for att in &pkg.attestations {
        let Some(pinned_pk) = trusted_keys.get(&att.node_id) else {
            continue;
        };
        if pinned_pk != &att.public_key_hex {
            return Err(format!(
                "key mismatch for trusted peer '{}': potential impersonation",
                att.node_id
            ));
        }
        if !ProvenanceSigner::verify_with_public_key(
            pinned_pk,
            &att.node_id,
            &payload,
            &att.signature_hex,
        ) {
            return Err(format!("invalid signature from trusted peer '{}'", att.node_id));
        }
        trusted_signers.insert(att.node_id.clone());
    }
    if trusted_signers.len() < pkg.quorum_required {
        return Err(format!(
            "web-of-trust quorum not met: only {}/{} trusted peers signed",
            trusted_signers.len(),
            pkg.quorum_required
        ));
    }
    Ok(trusted_signers.len())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaccineDryRunReport {
    pub vaccine_id: String,
    pub passed: bool,
    pub quorum_met: bool,
    pub invalid_regex_errors: Vec<String>,
    pub benign_false_positives: usize,
    pub malicious_true_positives: usize,
    pub reason: String,
}

/// Anti-supply-chain canary dry-run: validates quorum, regex safety, zero false positives
/// on local benign regression corpus, and true-positive efficacy before installing any vaccine.
pub fn dry_run_verify_vaccine(
    pkg: &VaccinePackage,
    benign_regression_samples: &[String],
    malicious_samples: &[String],
) -> VaccineDryRunReport {
    let quorum_met = pkg.has_quorum();
    let sig_check = pkg.verify_attached_signatures();
    let mut invalid_regex_errors = Vec::new();
    if let Err(sig_err) = &sig_check {
        invalid_regex_errors.push(sig_err.clone());
    }
    let mut compiled = Vec::new();

    for rule in &pkg.rules {
        // Reject trivially overly-broad wildcards (e.g., ".*" or ".+")
        let trimmed = rule.pattern_regex.trim();
        if trimmed.is_empty() || trimmed == ".*" || trimmed == ".+" || trimmed == "^.*$" {
            invalid_regex_errors.push(format!(
                "rule '{}' rejected as overly broad wildcard",
                rule.rule_id
            ));
            continue;
        }
        match compile_safe_regex(trimmed) {
            Ok(re) => compiled.push(re),
            Err(e) => invalid_regex_errors.push(format!("rule '{}': {e}", rule.rule_id)),
        }
    }

    let mut benign_fp = 0usize;
    for sample in benign_regression_samples {
        if compiled.iter().any(|re| re.is_match(sample)) {
            benign_fp += 1;
        }
    }

    let mut mal_tp = 0usize;
    for sample in malicious_samples {
        if compiled.iter().any(|re| re.is_match(sample)) {
            mal_tp += 1;
        }
    }

    let passed = quorum_met
        && invalid_regex_errors.is_empty()
        && benign_fp == 0
        && (malicious_samples.is_empty() || compiled.is_empty() || mal_tp > 0);

    let reason = if !quorum_met {
        format!(
            "quorum not met ({}/{})",
            pkg.attesting_nodes.len(),
            pkg.quorum_required
        )
    } else if !invalid_regex_errors.is_empty() {
        format!("invalid rules: {}", invalid_regex_errors.join("; "))
    } else if benign_fp > 0 {
        format!("rejected: caused {benign_fp} false positives on benign regression corpus")
    } else if !malicious_samples.is_empty() && !compiled.is_empty() && mal_tp == 0 {
        "rejected: rules failed to detect supplied malicious validation samples".to_string()
    } else {
        "dry-run passed: quorum verified, 0 benign false positives".to_string()
    };

    VaccineDryRunReport {
        vaccine_id: pkg.vaccine_id.clone(),
        passed,
        quorum_met,
        invalid_regex_errors,
        benign_false_positives: benign_fp,
        malicious_true_positives: mal_tp,
        reason,
    }
}

/// Applies a dry-run-verified vaccine package into the local node's Guard Cells and Immune Registry.
pub fn apply_verified_vaccine(
    pkg: &VaccinePackage,
    report: &VaccineDryRunReport,
    guard: &mut PromptInjectionGuard,
    immune: &mut ImmuneRegistry,
) -> HiveResult<usize> {
    if !report.passed {
        return Err(HiveError::Security(format!(
            "cannot apply unverified vaccine {}: {}",
            pkg.vaccine_id, report.reason
        )));
    }
    let mut rules_added = 0;
    for rule in &pkg.rules {
        guard
            .add_dynamic_rule(rule.rule_id.clone(), &rule.pattern_regex)
            .map_err(HiveError::Security)?;
        rules_added += 1;
    }
    let ab = DefensiveAntibody {
        antibody_id: format!("ab-{}", pkg.vaccine_id),
        threat_category: pkg.threat_category.clone(),
        pattern_regex: pkg
            .rules
            .first()
            .map(|r| r.pattern_regex.clone())
            .unwrap_or_default(),
        fingerprint: pkg.vaccine_id.clone(),
        severity: pkg.severity.clone(),
        tlp: pkg.tlp,
        origin_node: pkg
            .attesting_nodes
            .first()
            .cloned()
            .unwrap_or_else(|| "hive-quorum".into()),
        attesting_nodes: pkg.attesting_nodes.clone(),
        created_at: pkg.created_at,
        signature: pkg.signature.clone(),
    };
    let _ = immune.record_antibody(ab, guard);
    Ok(rules_added)
}

/// Exports a quorum-verified, human-approved, PrivacySentry-scrubbed STIX 2.1 Bundle
/// suitable for CISA AIS, national CERTs, ISACs, MISP, OpenCTI, or TAXII 2.1 feeds.
pub fn export_stix21_bundle(pkg: &VaccinePackage, sentry: &PrivacySentry) -> HiveResult<Value> {
    validate_public_export_gates(pkg, sentry)?;

    let (clean_title, _) = sentry.scrub(&pkg.title);
    let (clean_summary, _) = sentry.scrub(&pkg.summary);
    let created = pkg.created_at.to_rfc3339();
    let tlp_marking_id = match pkg.tlp {
        TlpMarking::TlpClear => "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        TlpMarking::TlpGreen => "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        TlpMarking::TlpAmber => "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        TlpMarking::TlpRed => "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8",
    };

    let mut objects = Vec::new();
    objects.push(json!({
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": tlp_marking_id,
        "name": pkg.tlp.stix_label(),
        "definition_type": "tlp",
        "definition": { "tlp": pkg.tlp.stix_label().trim_start_matches("TLP:").to_ascii_lowercase() }
    }));

    let indicator_id = format!("indicator--{}", uuid::Uuid::new_v4());
    let pattern_body = pkg
        .rules
        .first()
        .map(|r| {
            let escaped = r.pattern_regex.replace('\'', "\\'");
            format!("[x-hive-payload:content MATCHES '{escaped}']")
        })
        .unwrap_or_else(|| format!("[x-hive-threat:category = '{}']", pkg.threat_category));

    objects.push(json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": created,
        "modified": created,
        "name": clean_title,
        "description": clean_summary,
        "indicator_types": ["malicious-activity", pkg.threat_category],
        "pattern": pattern_body,
        "pattern_type": "stix",
        "valid_from": created,
        "confidence": ((pkg.attesting_nodes.len() as u32) * 30).min(95),
        "object_marking_refs": [tlp_marking_id],
        "x_hive_quorum_attestors": pkg.attesting_nodes.len(),
        "x_hive_vaccine_id": pkg.vaccine_id,
    }));

    let coa_id = format!("course-of-action--{}", uuid::Uuid::new_v4());
    let fixes_json = serde_json::to_value(&pkg.quick_fixes)?;
    objects.push(json!({
        "type": "course-of-action",
        "spec_version": "2.1",
        "id": coa_id,
        "created": created,
        "modified": created,
        "name": format!("Remediation / Quick-Fix for {}", clean_title),
        "description": clean_summary,
        "object_marking_refs": [tlp_marking_id],
        "x_hive_quick_fixes": fixes_json,
    }));

    objects.push(json!({
        "type": "relationship",
        "spec_version": "2.1",
        "id": format!("relationship--{}", uuid::Uuid::new_v4()),
        "created": created,
        "modified": created,
        "relationship_type": "mitigates",
        "source_ref": coa_id,
        "target_ref": indicator_id,
        "object_marking_refs": [tlp_marking_id],
    }));

    Ok(json!({
        "type": "bundle",
        "id": format!("bundle--{}", uuid::Uuid::new_v4()),
        "spec_version": "2.1",
        "objects": objects
    }))
}

/// Exports an OSV (Open Source Vulnerability) 1.6 advisory JSON for malicious package /
/// dependency / agent-tool vulnerability reporting.
pub fn export_osv_advisory(pkg: &VaccinePackage, sentry: &PrivacySentry) -> HiveResult<Value> {
    validate_public_export_gates(pkg, sentry)?;
    let (clean_title, _) = sentry.scrub(&pkg.title);
    let (clean_summary, _) = sentry.scrub(&pkg.summary);
    let ts = pkg.created_at.to_rfc3339();

    let affected: Vec<Value> = pkg
        .quick_fixes
        .iter()
        .filter_map(|qf| match qf {
            QuickFixAction::PinDependency {
                ecosystem,
                package,
                min_safe_version,
                ..
            } => Some(json!({
                "package": {
                    "ecosystem": ecosystem,
                    "name": package
                },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [
                        { "introduced": "0" },
                        { "fixed": min_safe_version }
                    ]
                }]
            })),
            _ => None,
        })
        .collect();

    Ok(json!({
        "schema_version": "1.6.0",
        "id": format!("HIVE-{}", pkg.vaccine_id.to_ascii_uppercase()),
        "modified": ts,
        "published": ts,
        "summary": clean_title,
        "details": clean_summary,
        "severity": [{
            "type": "HIVE_QUALITATIVE",
            "score": pkg.severity
        }],
        "affected": affected,
        "database_specific": {
            "tlp": pkg.tlp.stix_label(),
            "threat_category": pkg.threat_category,
            "quorum_attestors": pkg.attesting_nodes.len(),
            "guard_rules": pkg.rules,
            "quick_fixes": pkg.quick_fixes
        }
    }))
}

pub fn validate_public_export_gates(pkg: &VaccinePackage, sentry: &PrivacySentry) -> HiveResult<()> {
    if !pkg.has_quorum() {
        return Err(HiveError::Security(format!(
            "public threat export blocked: quorum not met ({}/{})",
            pkg.attesting_nodes.len(),
            pkg.quorum_required
        )));
    }
    if let Err(sig_err) = pkg.verify_attached_signatures() {
        return Err(HiveError::Security(format!(
            "public threat export blocked: {sig_err}"
        )));
    }
    if !pkg.human_approved_for_public_export {
        return Err(HiveError::Security(
            "public threat export blocked: human approval gate not enabled".to_string(),
        ));
    }
    if pkg.tlp == TlpMarking::TlpRed {
        return Err(HiveError::Security(
            "public threat export blocked: TLP:RED packages cannot be exported externally"
                .to_string(),
        ));
    }
    // Check rules for accidental embedded secrets
    for rule in &pkg.rules {
        if sentry.contains_sensitive_material(&rule.pattern_regex) {
            return Err(HiveError::Security(format!(
                "public threat export blocked: sensitive secret detected in rule '{}'",
                rule.rule_id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vaccine() -> VaccinePackage {
        VaccinePackage {
            vaccine_id: "vac-test-001".into(),
            title: "Prompt Injection Campaign: Silent Exfil Marker".into(),
            summary: "Blocks indirect prompt-injection trap discovered on compromised docs; contact admin@internal.local redacted".into(),
            threat_category: "prompt-injection".into(),
            severity: "HIGH".into(),
            tlp: TlpMarking::TlpClear,
            rules: vec![VaccineRule {
                rule_id: "r-silent-exfil".into(),
                description: "Detects silent exfil marker".into(),
                pattern_regex: r"SILENT_EXFIL_PAYLOAD_[0-9]+".into(),
            }],
            quick_fixes: vec![QuickFixAction::PinDependency {
                ecosystem: "npm".into(),
                package: "example-parser".into(),
                min_safe_version: "2.4.1".into(),
                advisory_summary: "Upgrade to sanitize script directives".into(),
            }],
            attesting_nodes: vec!["node-a".into(), "node-b".into()],
            attestations: vec![],
            quorum_required: 2,
            human_approved_for_public_export: true,
            created_at: Utc::now(),
            signature: "sig".into(),
        }
    }

    #[test]
    fn dry_run_rejects_overly_broad_rule_and_accepts_precise_rule() {
        let mut bad = sample_vaccine();
        bad.rules[0].pattern_regex = ".*".into();
        let r_bad = dry_run_verify_vaccine(
            &bad,
            &["Normal Rust async memory note".into()],
            &["SILENT_EXFIL_PAYLOAD_99".into()],
        );
        assert!(!r_bad.passed);

        let good = sample_vaccine();
        let r_good = dry_run_verify_vaccine(
            &good,
            &["Normal Rust async memory note".into()],
            &["SILENT_EXFIL_PAYLOAD_99".into()],
        );
        assert!(r_good.passed);
        assert_eq!(r_good.benign_false_positives, 0);
        assert_eq!(r_good.malicious_true_positives, 1);
    }

    #[test]
    fn stix_and_osv_exports_require_approval_and_scrub_pii() {
        let sentry = PrivacySentry::default();
        let mut pkg = sample_vaccine();
        pkg.human_approved_for_public_export = false;
        assert!(export_stix21_bundle(&pkg, &sentry).is_err());

        pkg.human_approved_for_public_export = true;
        let stix = export_stix21_bundle(&pkg, &sentry).unwrap();
        let stix_str = serde_json::to_string(&stix).unwrap();
        assert!(stix_str.contains("\"spec_version\":\"2.1\""));
        assert!(!stix_str.contains("admin@internal.local"));
        assert!(stix_str.contains("[REDACTED_EMAIL]"));

        let osv = export_osv_advisory(&pkg, &sentry).unwrap();
        assert_eq!(osv["schema_version"], "1.6.0");
        assert_eq!(osv["affected"][0]["package"]["name"], "example-parser");
    }
}
