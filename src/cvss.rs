// File: src/cvss.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>


use super::core::{AnalysisResult, Control, Impact, Likelihood, QualitativeLevel, RiskScenario};
use super::error::{Result, RiskAnalysisError};
use super::qualitative::RiskMatrix;
use super::traits::{AnalysisContext, ControlEffectivenessCalculator, RiskAnalyzer};

#[derive(Clone, Debug)]
pub struct CvssScoreMapping {
    pub low_max: f64,

    pub medium_max: f64,

    pub high_max: f64,
}

impl Default for CvssScoreMapping {
    fn default() -> Self {
        CvssScoreMapping {
            low_max: 3.9,
            medium_max: 6.9,
            high_max: 8.9,
        }
    }
}

fn map_score_to_level(score: f64, mapping: &CvssScoreMapping) -> QualitativeLevel {
    if score <= 0.0 {
        QualitativeLevel::VeryLow
    } else if score <= mapping.low_max {
        QualitativeLevel::Low
    } else if score <= mapping.medium_max {
        QualitativeLevel::Medium
    } else if score <= mapping.high_max {
        QualitativeLevel::High
    } else {
        QualitativeLevel::VeryHigh
    }
}

#[derive(Debug, Clone)]
pub struct CvssRiskAnalyzer<'a, C>
where
    C: ControlEffectivenessCalculator,
{
    control_calculator: &'a C,

    risk_matrix: &'a RiskMatrix,

    score_mapping: CvssScoreMapping,
}

impl<'a, C> CvssRiskAnalyzer<'a, C>
where
    C: ControlEffectivenessCalculator,
{
    pub fn new(
        control_calculator: &'a C,
        risk_matrix: &'a RiskMatrix,
        score_mapping: Option<CvssScoreMapping>,
    ) -> Self {
        Self {
            control_calculator,
            risk_matrix,
            score_mapping: score_mapping.unwrap_or_default(),
        }
    }
}

impl<'a, C> RiskAnalyzer for CvssRiskAnalyzer<'a, C>
where
    C: ControlEffectivenessCalculator + Sync + Send,
{
    fn analyze(
        &self,
        scenario: &RiskScenario,
        context: &AnalysisContext,
    ) -> Result<AnalysisResult> {
        let vulnerability = context.get_vulnerability(&scenario.vulnerability_id)?;

        let cvss_score = vulnerability
            .cvss
            .as_ref()
            .and_then(|provider| provider.get_cvss_score())
            .ok_or_else(|| {
                RiskAnalysisError::MissingData(format!(
                    "CVSS score missing or provider not set for vulnerability '{}'",
                    vulnerability.id
                ))
            })?;

        let inherent_level = map_score_to_level(cvss_score, &self.score_mapping);
        let inherent_likelihood = Likelihood::Qualitative(inherent_level);
        let inherent_impact = Impact::QualitativeOverall(inherent_level);

        let controls: Vec<&Control> = context.get_controls(&scenario.applied_controls)?;

        let residual_likelihood = self.control_calculator.calculate_residual_likelihood(
            &inherent_likelihood,
            &controls,
            context,
        )?;
        let residual_impact = self.control_calculator.calculate_residual_impact(
            &inherent_impact,
            &controls,
            context,
        )?;

        let residual_likelihood_level = match residual_likelihood {
            Likelihood::Qualitative(level) => level,
            _ => {
                return Err(RiskAnalysisError::UnsupportedCalculation(
                    "CVSS Analyzer requires ControlEffectivenessCalculator to return Qualitative Likelihood".into(),
                ))
            }
        };
        let residual_impact_level = match residual_impact {
            Impact::QualitativeOverall(level) => level,


            _ => {
                return Err(RiskAnalysisError::UnsupportedCalculation(
                    "CVSS Analyzer requires ControlEffectivenessCalculator to return QualitativeOverall Impact".into(),
                ))
            }
        };

        let inherent_risk_level = self
            .risk_matrix
            .get_risk_level(inherent_level, inherent_level)?;

        let residual_risk_level = self
            .risk_matrix
            .get_risk_level(residual_likelihood_level, residual_impact_level)?;

        Ok(AnalysisResult::Qualitative {
            inherent_risk: inherent_risk_level,
            residual_risk: residual_risk_level,
            likelihood: residual_likelihood_level,
            impact: residual_impact_level,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{ControlEffectiveness, CvssV3_1};

    use crate::Vulnerability;
    use crate::policy::QualitativePolicy;
    use crate::qualitative::ConfigurableQualitativeEffectivenessCalculator;
    use std::collections::HashMap;

    fn get_default_test_policy() -> QualitativePolicy {
        QualitativePolicy::default_policy().expect("Failed to create default policy for testing")
    }

    fn create_test_matrix_from_policy(policy: &QualitativePolicy) -> RiskMatrix {
        policy
            .build_risk_matrix()
            .expect("Failed to build matrix from policy")
    }

    fn _create_test_matrix_direct() -> RiskMatrix {
        let mut mapping = HashMap::new();
        let levels = [
            QualitativeLevel::VeryLow,
            QualitativeLevel::Low,
            QualitativeLevel::Medium,
            QualitativeLevel::High,
            QualitativeLevel::VeryHigh,
        ];

        for (l_idx, likelihood) in levels.iter().enumerate() {
            for (i_idx, impact) in levels.iter().enumerate() {
                let risk_idx = l_idx.max(i_idx);
                mapping.insert((*likelihood, *impact), levels[risk_idx]);
            }
        }
        RiskMatrix::new(mapping).expect("Failed to create test matrix")
    }

    fn create_test_context<'a>(
        vulnerabilities: &'a HashMap<String, Vulnerability>,
        controls: &'a HashMap<String, Control>,
    ) -> AnalysisContext<'a> {
        AnalysisContext {
            assets: HashMap::new(),
            threats: HashMap::new(),
            vulnerabilities: vulnerabilities
                .iter()
                .map(|(k, v)| (k.clone(), v))
                .collect(),
            controls: controls.iter().map(|(k, v)| (k.clone(), v)).collect(),
        }
    }

    #[test]
    fn test_cvss_score_mapping() {
        let mapping = CvssScoreMapping::default();

        assert_eq!(map_score_to_level(0.0, &mapping), QualitativeLevel::VeryLow);
        assert_eq!(map_score_to_level(2.5, &mapping), QualitativeLevel::Low);
        assert_eq!(map_score_to_level(3.9, &mapping), QualitativeLevel::Low);
        assert_eq!(map_score_to_level(4.0, &mapping), QualitativeLevel::Medium);
        assert_eq!(map_score_to_level(6.9, &mapping), QualitativeLevel::Medium);
        assert_eq!(map_score_to_level(7.0, &mapping), QualitativeLevel::High);
        assert_eq!(map_score_to_level(8.9, &mapping), QualitativeLevel::High);
        assert_eq!(
            map_score_to_level(9.0, &mapping),
            QualitativeLevel::VeryHigh
        );
        assert_eq!(
            map_score_to_level(10.0, &mapping),
            QualitativeLevel::VeryHigh
        );
    }

    #[test]
    fn test_cvss_analysis_no_controls() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let analyzer = CvssRiskAnalyzer::new(&effectiveness_calc, &matrix, None);

        let vuln = Vulnerability {
            id: "V001".to_string(),
            name: "Test Vuln".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: Some(Box::new(CvssV3_1 {
                score: 7.8,
                vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H".to_string(),
            })),
            tags: None,
        };
        let mut vulnerabilities = HashMap::new();
        vulnerabilities.insert(vuln.id.clone(), vuln);

        let scenario = RiskScenario {
            id: "R-CVSS-01".to_string(),
            description: "CVSS test no controls".to_string(),
            asset_id: "A001".to_string(),
            threat_id: "T001".to_string(),
            vulnerability_id: "V001".to_string(),

            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Medium),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Medium),
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };

        let controls = HashMap::new();
        let context = create_test_context(&vulnerabilities, &controls);

        let result = analyzer.analyze(&scenario, &context).unwrap();

        match result {
            AnalysisResult::Qualitative {
                inherent_risk,
                residual_risk,
                likelihood,
                impact,
            } => {
                assert_eq!(likelihood, QualitativeLevel::High);
                assert_eq!(impact, QualitativeLevel::High);
                assert_eq!(residual_risk, QualitativeLevel::High);
                assert_eq!(inherent_risk, QualitativeLevel::High);
            }
            _ => panic!("Expected Qualitative result"),
        }
    }

    #[test]
    fn test_cvss_analysis_with_controls() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let analyzer = CvssRiskAnalyzer::new(&effectiveness_calc, &matrix, None);

        let vuln = Vulnerability {
            id: "V002".to_string(),
            name: "Critical Vuln".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: Some(Box::new(CvssV3_1 {
                score: 9.5,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".to_string(),
            })),
            tags: None,
        };
        let mut vulnerabilities = HashMap::new();
        vulnerabilities.insert(vuln.id.clone(), vuln);

        let control1 = Control {
            id: "C001".to_string(),
            name: "Mitigation".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
            tags: None,
        };
        let mut controls = HashMap::new();
        controls.insert(control1.id.clone(), control1);

        let scenario = RiskScenario {
            id: "R-CVSS-02".to_string(),
            description: "CVSS test with controls".to_string(),
            asset_id: "A002".to_string(),
            threat_id: "T002".to_string(),
            vulnerability_id: "V002".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Low),
            applied_controls: vec!["C001".to_string()],
            fair_factors: None,
            tags: None,
        };

        let context = create_test_context(&vulnerabilities, &controls);

        let result = analyzer.analyze(&scenario, &context).unwrap();

        match result {
            AnalysisResult::Qualitative {
                inherent_risk,
                residual_risk,
                likelihood,
                impact,
            } => {
                assert_eq!(likelihood, QualitativeLevel::High);
                assert_eq!(impact, QualitativeLevel::VeryHigh);
                assert_eq!(residual_risk, QualitativeLevel::VeryHigh);
                assert_eq!(inherent_risk, QualitativeLevel::VeryHigh);
            }
            _ => panic!("Expected Qualitative result"),
        }
    }

    #[test]
    fn test_cvss_analysis_missing_score() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let analyzer = CvssRiskAnalyzer::new(&effectiveness_calc, &matrix, None);

        let vuln = Vulnerability {
            id: "V003".to_string(),
            name: "No CVSS Vuln".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: None,
            tags: None,
        };
        let mut vulnerabilities = HashMap::new();
        vulnerabilities.insert(vuln.id.clone(), vuln);

        let scenario = RiskScenario {
            id: "R-CVSS-03".to_string(),
            description: "CVSS test missing score".to_string(),
            asset_id: "A003".to_string(),
            threat_id: "T003".to_string(),
            vulnerability_id: "V003".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Low),
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };

        let controls = HashMap::new();
        let context = create_test_context(&vulnerabilities, &controls);

        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_err());
        match result.unwrap_err() {
            RiskAnalysisError::MissingData(msg) => {
                assert!(msg.contains("CVSS score missing"));
                assert!(msg.contains("V003"));
            }
            e => panic!("Expected MissingData error, got {:?}", e),
        }
    }
}
