// File: src/traits.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use super::core::{
    AnalysisResult, Asset, Control, Impact, Likelihood, RiskScenario, Threat, Vulnerability,
};
use super::error::Result;
use std::collections::HashMap;

pub trait RiskAnalyzer {
    fn analyze(&self, scenario: &RiskScenario, context: &AnalysisContext)
    -> Result<AnalysisResult>;
}

pub trait ControlEffectivenessCalculator {
    fn calculate_residual_likelihood(
        &self,
        inherent_likelihood: &Likelihood,
        controls: &[&Control],
        context: &AnalysisContext,
    ) -> Result<Likelihood>;

    fn calculate_residual_impact(
        &self,
        inherent_impact: &Impact,
        controls: &[&Control],
        context: &AnalysisContext,
    ) -> Result<Impact>;
}

pub trait RiskCalculator {
    fn calculate_risk(
        &self,
        likelihood: &Likelihood,
        impact: &Impact,
        context: &AnalysisContext,

        inherent_likelihood: Option<&Likelihood>,
        inherent_impact: Option<&Impact>,
    ) -> Result<AnalysisResult>;
}

#[derive(Default)]
pub struct AnalysisContext<'a> {
    pub assets: HashMap<String, &'a Asset>,
    pub threats: HashMap<String, &'a Threat>,
    pub vulnerabilities: HashMap<String, &'a Vulnerability>,
    pub controls: HashMap<String, &'a Control>,
}

impl<'a> AnalysisContext<'a> {
    pub fn get_control(&self, control_id: &str) -> Result<&'a Control> {
        self.controls.get(control_id).copied().ok_or_else(|| {
            super::error::RiskAnalysisError::LookupError(format!(
                "Control ID '{}' not found in context",
                control_id
            ))
        })
    }

    pub fn get_controls(&self, control_ids: &[String]) -> Result<Vec<&'a Control>> {
        control_ids.iter().map(|id| self.get_control(id)).collect()
    }

    pub fn get_asset(&self, asset_id: &str) -> Result<&'a Asset> {
        self.assets.get(asset_id).copied().ok_or_else(|| {
            super::error::RiskAnalysisError::LookupError(format!(
                "Asset ID '{}' not found in context",
                asset_id
            ))
        })
    }

    pub fn get_threat(&self, threat_id: &str) -> Result<&'a Threat> {
        self.threats.get(threat_id).copied().ok_or_else(|| {
            super::error::RiskAnalysisError::LookupError(format!(
                "Threat ID '{}' not found in context",
                threat_id
            ))
        })
    }

    pub fn get_vulnerability(&self, vulnerability_id: &str) -> Result<&'a Vulnerability> {
        self.vulnerabilities
            .get(vulnerability_id)
            .copied()
            .ok_or_else(|| {
                super::error::RiskAnalysisError::LookupError(format!(
                    "Vulnerability ID '{}' not found in context",
                    vulnerability_id
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::*;
    use crate::error::RiskAnalysisError;
    use std::collections::HashMap;

    #[test]
    fn test_analysis_context_default() {
        let context = AnalysisContext::default();
        assert!(context.assets.is_empty());
        assert!(context.threats.is_empty());
        assert!(context.vulnerabilities.is_empty());
        assert!(context.controls.is_empty());
    }

    #[test]
    fn test_analysis_context_getters() {
        let asset1 = Asset {
            id: "A001".to_string(),
            name: "Server".to_string(),
            description: "".to_string(),
            value: AssetValue::QualitativeOverall(QualitativeLevel::High),
            tags: None,
        };
        let threat1 = Threat {
            id: "T001".to_string(),
            name: "Malware".to_string(),
            description: "".to_string(),
            actor_type: None,
            motivation: None,
            capability: None,
            tags: None,
        };
        let vuln1 = Vulnerability {
            id: "V001".to_string(),
            name: "Unpatched OS".to_string(),
            description: "".to_string(),
            affected_assets: vec!["A001".to_string()],
            cvss: None,
            tags: None,
        };
        let control1 = Control {
            id: "C001".to_string(),
            name: "Firewall".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::Medium),
            tags: None,
        };
        let control2 = Control {
            id: "C002".to_string(),
            name: "Antivirus".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
            tags: None,
        };

        let mut assets_map = HashMap::new();
        assets_map.insert(asset1.id.clone(), &asset1);

        let mut threats_map = HashMap::new();
        threats_map.insert(threat1.id.clone(), &threat1);

        let mut vulns_map = HashMap::new();
        vulns_map.insert(vuln1.id.clone(), &vuln1);

        let mut controls_map = HashMap::new();
        controls_map.insert(control1.id.clone(), &control1);
        controls_map.insert(control2.id.clone(), &control2);

        let context = AnalysisContext {
            assets: assets_map,
            threats: threats_map,
            vulnerabilities: vulns_map,
            controls: controls_map,
        };

        assert_eq!(context.get_asset("A001").unwrap(), &asset1);
        assert_eq!(context.get_threat("T001").unwrap(), &threat1);
        assert_eq!(context.get_vulnerability("V001").unwrap(), &vuln1);
        assert_eq!(context.get_control("C001").unwrap(), &control1);
        assert_eq!(context.get_control("C002").unwrap(), &control2);

        match context.get_asset("A999") {
            Err(RiskAnalysisError::LookupError(msg)) => assert!(msg.contains("Asset ID 'A999'")),
            _ => panic!("Expected LookupError for missing asset"),
        }
        match context.get_threat("T999") {
            Err(RiskAnalysisError::LookupError(msg)) => assert!(msg.contains("Threat ID 'T999'")),
            _ => panic!("Expected LookupError for missing threat"),
        }
        match context.get_vulnerability("V999") {
            Err(RiskAnalysisError::LookupError(msg)) => {
                assert!(msg.contains("Vulnerability ID 'V999'"))
            }
            _ => panic!("Expected LookupError for missing vulnerability"),
        }
        match context.get_control("C999") {
            Err(RiskAnalysisError::LookupError(msg)) => assert!(msg.contains("Control ID 'C999'")),
            _ => panic!("Expected LookupError for missing control"),
        }

        let control_ids_ok = vec!["C001".to_string(), "C002".to_string()];
        let fetched_controls_ok = context.get_controls(&control_ids_ok).unwrap();
        assert_eq!(fetched_controls_ok.len(), 2);
        assert!(fetched_controls_ok.contains(&&control1));
        assert!(fetched_controls_ok.contains(&&control2));

        let control_ids_fail = vec!["C001".to_string(), "C999".to_string()];
        match context.get_controls(&control_ids_fail) {
            Err(RiskAnalysisError::LookupError(msg)) => assert!(msg.contains("Control ID 'C999'")),
            _ => panic!("Expected LookupError for missing control in get_controls"),
        }
    }
}
