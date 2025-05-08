// File: src/qualitative.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use super::core::{
    AnalysisResult, CiaLevel, CiaValue, Control, ControlEffectiveness, ControlEffectivenessValue,
    Impact, Likelihood, QualitativeLevel, RiskScenario,
};
use super::error::{Result, RiskAnalysisError};

use super::policy::QualitativePolicy;
use super::traits::{
    AnalysisContext, ControlEffectivenessCalculator, RiskAnalyzer, RiskCalculator,
};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct RiskMatrix {
    matrix: HashMap<(QualitativeLevel, QualitativeLevel), QualitativeLevel>,
}

impl RiskMatrix {
    pub fn new(
        matrix_mapping: HashMap<(QualitativeLevel, QualitativeLevel), QualitativeLevel>,
    ) -> Result<Self> {
        if matrix_mapping.is_empty() {
            return Err(RiskAnalysisError::ConfigurationError(
                "Risk matrix mapping cannot be empty.".to_string(),
            ));
        }

        Ok(Self {
            matrix: matrix_mapping,
        })
    }

    pub fn get_risk_level(
        &self,
        likelihood: QualitativeLevel,
        impact: QualitativeLevel,
    ) -> Result<QualitativeLevel> {
        self.matrix
            .get(&(likelihood, impact))
            .copied()
            .ok_or_else(|| {
                RiskAnalysisError::ConfigurationError(format!(
                    "Risk matrix does not contain entry for Likelihood::{:?} and Impact::{:?}",
                    likelihood, impact
                ))
            })
    }
}

#[derive(Debug, Clone)]
pub struct ConfigurableQualitativeEffectivenessCalculator<'a> {
    policy: &'a QualitativePolicy,
}

impl<'a> ConfigurableQualitativeEffectivenessCalculator<'a> {
    pub fn new(policy: &'a QualitativePolicy) -> Self {
        Self { policy }
    }
}

impl<'a> ControlEffectivenessCalculator for ConfigurableQualitativeEffectivenessCalculator<'a> {
    fn calculate_residual_likelihood(
        &self,
        inherent_likelihood: &Likelihood,
        controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Likelihood> {
        let inherent_level = match inherent_likelihood {
            Likelihood::Qualitative(level) => *level,
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let mut total_reduction_steps = 0;
        for control in controls {
            let effectiveness_level = match &control.effectiveness {
                ControlEffectiveness::QualitativeOverall(eff_level) => Some(*eff_level),
                ControlEffectiveness::Detailed {
                    likelihood_reduction: Some(ControlEffectivenessValue::Qualitative(eff_level)),
                    ..
                } => Some(*eff_level),
                _ => None,
            };

            if let Some(eff_level) = effectiveness_level {
                if let Some(rule) = self.policy.get_weighting_rule(eff_level) {
                    total_reduction_steps += rule.likelihood_reduction_steps;
                }
            }
        }

        let mut residual_level = inherent_level;
        for _ in 0..total_reduction_steps {
            residual_level = match residual_level {
                QualitativeLevel::VeryHigh => QualitativeLevel::High,
                QualitativeLevel::High => QualitativeLevel::Medium,
                QualitativeLevel::Medium => QualitativeLevel::Low,
                QualitativeLevel::Low => QualitativeLevel::VeryLow,
                QualitativeLevel::VeryLow => QualitativeLevel::VeryLow,
            };
        }

        Ok(Likelihood::Qualitative(residual_level))
    }

    fn calculate_residual_impact(
        &self,
        inherent_impact: &Impact,
        controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Impact> {
        let inherent_level = match inherent_impact {
            Impact::QualitativeOverall(level) => *level,
            Impact::QualitativeCia(cia_value) => {
                DefaultQualitativeRiskCalculator::map_cia_to_qualitative(cia_value)
            }
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let mut total_reduction_steps = 0;
        for control in controls {
            let effectiveness_level = match &control.effectiveness {
                ControlEffectiveness::QualitativeOverall(eff_level) => Some(*eff_level),
                ControlEffectiveness::Detailed {
                    impact_reduction: Some(ControlEffectivenessValue::Qualitative(eff_level)),
                    ..
                } => Some(*eff_level),
                _ => None,
            };

            if let Some(eff_level) = effectiveness_level {
                if let Some(rule) = self.policy.get_weighting_rule(eff_level) {
                    total_reduction_steps += rule.impact_reduction_steps;
                }
            }
        }

        let mut residual_level = inherent_level;
        for _ in 0..total_reduction_steps {
            residual_level = match residual_level {
                QualitativeLevel::VeryHigh => QualitativeLevel::High,
                QualitativeLevel::High => QualitativeLevel::Medium,
                QualitativeLevel::Medium => QualitativeLevel::Low,
                QualitativeLevel::Low => QualitativeLevel::VeryLow,
                QualitativeLevel::VeryLow => QualitativeLevel::VeryLow,
            };
        }

        Ok(Impact::QualitativeOverall(residual_level))
    }
}

#[derive(Debug, Clone)]
pub struct DefaultQualitativeRiskCalculator {
    risk_matrix: RiskMatrix,
}

impl DefaultQualitativeRiskCalculator {
    pub fn new(risk_matrix: RiskMatrix) -> Self {
        Self { risk_matrix }
    }

    fn map_cia_to_qualitative(cia: &CiaValue) -> QualitativeLevel {
        match *[cia.confidentiality, cia.integrity, cia.availability]
            .iter()
            .max()
            .unwrap_or(&CiaLevel::None)
        {
            CiaLevel::None => QualitativeLevel::VeryLow,
            CiaLevel::Low => QualitativeLevel::Low,
            CiaLevel::Medium => QualitativeLevel::Medium,
            CiaLevel::High => QualitativeLevel::High,
        }
    }
}

impl RiskCalculator for DefaultQualitativeRiskCalculator {
    fn calculate_risk(
        &self,
        likelihood: &Likelihood,
        impact: &Impact,
        _context: &AnalysisContext,
        inherent_likelihood: Option<&Likelihood>,
        inherent_impact: Option<&Impact>,
    ) -> Result<AnalysisResult> {
        let residual_likelihood_level = match likelihood {
            Likelihood::Qualitative(level) => *level,
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let residual_impact_level = match impact {
            Impact::QualitativeOverall(level) => *level,
            Impact::QualitativeCia(cia_value) => Self::map_cia_to_qualitative(cia_value),
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let residual_risk = self
            .risk_matrix
            .get_risk_level(residual_likelihood_level, residual_impact_level)?;

        let inherent_risk = match (inherent_likelihood, inherent_impact) {
            (Some(Likelihood::Qualitative(il)), Some(Impact::QualitativeOverall(ii))) => {
                self.risk_matrix.get_risk_level(*il, *ii)?
            }
            (Some(Likelihood::Qualitative(il)), Some(Impact::QualitativeCia(ii_cia))) => {
                let inherent_impact_level = Self::map_cia_to_qualitative(ii_cia);
                self.risk_matrix
                    .get_risk_level(*il, inherent_impact_level)?
            }

            _ => residual_risk,
        };

        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood: residual_likelihood_level,
            impact: residual_impact_level,
        })
    }
}

#[derive(Debug, Clone)]
pub struct QualitativeAnalyzer<C, R>
where
    C: ControlEffectivenessCalculator,
    R: RiskCalculator,
{
    effectiveness_calculator: C,
    risk_calculator: R,
}

impl<C, R> QualitativeAnalyzer<C, R>
where
    C: ControlEffectivenessCalculator,
    R: RiskCalculator,
{
    pub fn new(effectiveness_calculator: C, risk_calculator: R) -> Self {
        Self {
            effectiveness_calculator,
            risk_calculator,
        }
    }
}

impl<C, R> RiskAnalyzer for QualitativeAnalyzer<C, R>
where
    C: ControlEffectivenessCalculator + Sync + Send,
    R: RiskCalculator + Sync + Send,
{
    fn analyze(
        &self,
        scenario: &RiskScenario,
        context: &AnalysisContext,
    ) -> Result<AnalysisResult> {
        let applied_controls = context.get_controls(&scenario.applied_controls)?;

        let residual_likelihood = self
            .effectiveness_calculator
            .calculate_residual_likelihood(
                &scenario.inherent_likelihood,
                &applied_controls,
                context,
            )?;

        let residual_impact = self.effectiveness_calculator.calculate_residual_impact(
            &scenario.inherent_impact,
            &applied_controls,
            context,
        )?;

        self.risk_calculator.calculate_risk(
            &residual_likelihood,
            &residual_impact,
            context,
            Some(&scenario.inherent_likelihood),
            Some(&scenario.inherent_impact),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::*;
    use crate::policy::QualitativePolicy;
    use std::collections::HashMap;

    fn get_default_test_policy() -> QualitativePolicy {
        QualitativePolicy::default_policy().expect("Failed to create default policy for testing")
    }

    fn create_test_matrix_from_policy(policy: &QualitativePolicy) -> RiskMatrix {
        policy
            .build_risk_matrix()
            .expect("Failed to build matrix from policy")
    }

    fn create_test_context<'a>(controls: &'a HashMap<String, Control>) -> AnalysisContext<'a> {
        AnalysisContext {
            assets: HashMap::new(),
            threats: HashMap::new(),
            vulnerabilities: HashMap::new(),
            controls: controls.iter().map(|(k, v)| (k.clone(), v)).collect(),
        }
    }

    #[test]
    fn test_qualitative_analysis_no_controls() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let risk_calc = DefaultQualitativeRiskCalculator::new(matrix);
        let analyzer = QualitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let scenario = RiskScenario {
            id: "R001".to_string(),
            description: "Test scenario 1".to_string(),
            asset_id: "A001".to_string(),
            threat_id: "T001".to_string(),
            vulnerability_id: "V001".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::High),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Medium),
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };

        let controls = HashMap::new();
        let context = create_test_context(&controls);

        let result = analyzer.analyze(&scenario, &context).unwrap();

        match result {
            AnalysisResult::Qualitative {
                inherent_risk,
                residual_risk,
                likelihood,
                impact,
            } => {
                assert_eq!(likelihood, QualitativeLevel::High);
                assert_eq!(impact, QualitativeLevel::Medium);
                assert_eq!(residual_risk, QualitativeLevel::High);
                assert_eq!(inherent_risk, QualitativeLevel::High);
            }
            _ => panic!("Expected Qualitative result"),
        }
    }

    #[test]
    fn test_qualitative_analysis_with_controls() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let risk_calc = DefaultQualitativeRiskCalculator::new(matrix);
        let analyzer = QualitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let control1 = Control {
            id: "C001".to_string(),
            name: "Firewall".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
            tags: None,
        };
        let mut controls = HashMap::new();
        controls.insert(control1.id.clone(), control1);

        let scenario = RiskScenario {
            id: "R002".to_string(),
            description: "Test scenario 2".to_string(),
            asset_id: "A002".to_string(),
            threat_id: "T002".to_string(),
            vulnerability_id: "V002".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::VeryHigh),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::High),
            applied_controls: vec!["C001".to_string()],
            fair_factors: None,
            tags: None,
        };

        let context = create_test_context(&controls);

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
                assert_eq!(inherent_risk, QualitativeLevel::VeryHigh);
            }
            _ => panic!("Expected Qualitative result"),
        }
    }

    #[test]
    fn test_qualitative_analyzer_wrong_input_type() {
        let policy = get_default_test_policy();
        let matrix = create_test_matrix_from_policy(&policy);
        let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
        let risk_calc = DefaultQualitativeRiskCalculator::new(matrix);
        let analyzer = QualitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let scenario = RiskScenario {
            id: "R005".to_string(),
            description: "".to_string(),
            asset_id: "".to_string(),
            threat_id: "".to_string(),
            vulnerability_id: "".to_string(),
            inherent_likelihood: Likelihood::Quantitative {
                value: 0.1,
                unit: LikelihoodUnit::EventsPerYear,
                confidence: None,
            },
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::High),
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };
        let controls = HashMap::new();
        let context = create_test_context(&controls);
        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_err());

        assert!(matches!(
            result.unwrap_err(),
            RiskAnalysisError::UnsupportedAnalysisType
        ));
    }
}
