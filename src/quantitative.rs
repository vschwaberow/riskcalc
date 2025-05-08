// File: src/quantitative.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use super::core::{
    AnalysisResult, Control, ControlEffectiveness, ControlEffectivenessValue, Currency, Impact,
    Likelihood, LikelihoodUnit, RiskScenario,
};
use super::error::{Result, RiskAnalysisError};
use super::traits::{
    AnalysisContext, ControlEffectivenessCalculator, RiskAnalyzer, RiskCalculator,
};

#[derive(Debug, Clone)]
pub struct AleCalculationConfig {
    pub default_currency: Currency,

    pub required_likelihood_unit: LikelihoodUnit,
}

impl Default for AleCalculationConfig {
    fn default() -> Self {
        AleCalculationConfig {
            default_currency: Currency::USD,
            required_likelihood_unit: LikelihoodUnit::EventsPerYear,
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct DefaultQuantitativeEffectivenessCalculator {}

impl ControlEffectivenessCalculator for DefaultQuantitativeEffectivenessCalculator {
    fn calculate_residual_likelihood(
        &self,
        inherent_likelihood: &Likelihood,
        controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Likelihood> {
        let (mut residual_value, unit, confidence) = match inherent_likelihood {
            Likelihood::Quantitative {
                value,
                unit,
                confidence,
            } => (*value, unit.clone(), *confidence),
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        for control in controls {
            let reduction_factor = match &control.effectiveness {
                ControlEffectiveness::QuantitativeOverall(eff) => *eff,
                ControlEffectiveness::Detailed {
                    likelihood_reduction: Some(ControlEffectivenessValue::Quantitative(eff)),
                    ..
                } => *eff,
                _ => 0.0,
            };

            if !(0.0..=1.0).contains(&reduction_factor) {
                return Err(RiskAnalysisError::InvalidInput(format!(
                    "Control '{}' has invalid quantitative effectiveness factor: {}. Must be between 0.0 and 1.0.",
                    control.id, reduction_factor
                )));
            }

            residual_value *= 1.0 - reduction_factor;
        }

        residual_value = residual_value.max(0.0);

        Ok(Likelihood::Quantitative {
            value: residual_value,
            unit,
            confidence,
        })
    }

    fn calculate_residual_impact(
        &self,
        inherent_impact: &Impact,
        controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Impact> {
        let (mut residual_value, currency, confidence) = match inherent_impact {
            Impact::QuantitativeOverall {
                value,
                currency,
                confidence,
            } => (*value, *currency, *confidence),
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        for control in controls {
            let reduction_factor = match &control.effectiveness {
                ControlEffectiveness::Detailed {
                    impact_reduction: Some(ControlEffectivenessValue::Quantitative(eff)),
                    ..
                } => *eff,

                _ => 0.0,
            };

            if !(0.0..=1.0).contains(&reduction_factor) {
                return Err(RiskAnalysisError::InvalidInput(format!(
                    "Control '{}' has invalid quantitative impact effectiveness factor: {}. Must be between 0.0 and 1.0.",
                    control.id, reduction_factor
                )));
            }

            residual_value *= 1.0 - reduction_factor;
        }

        residual_value = residual_value.max(0.0);

        Ok(Impact::QuantitativeOverall {
            value: residual_value,
            currency,
            confidence,
        })
    }
}

#[derive(Debug, Clone)]
pub struct DefaultQuantitativeRiskCalculator {
    config: AleCalculationConfig,
}

impl DefaultQuantitativeRiskCalculator {
    pub fn new(config: AleCalculationConfig) -> Self {
        Self { config }
    }
}

impl RiskCalculator for DefaultQuantitativeRiskCalculator {
    fn calculate_risk(
        &self,
        likelihood: &Likelihood,
        impact: &Impact,
        _context: &AnalysisContext,
        inherent_likelihood: Option<&Likelihood>,
        inherent_impact: Option<&Impact>,
    ) -> Result<AnalysisResult> {
        let (residual_aro, likelihood_unit) = match likelihood {
            Likelihood::Quantitative { value, unit, .. } => {
                if unit != &self.config.required_likelihood_unit {
                    return Err(RiskAnalysisError::InvalidInput(format!(
                        "Quantitative ALE calculation requires LikelihoodUnit::{:?}, but got {:?}",
                        self.config.required_likelihood_unit, unit
                    )));
                }
                (*value, unit.clone())
            }
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let (residual_sle, currency) = match impact {
            Impact::QuantitativeOverall {
                value, currency, ..
            } => {
                if currency != &self.config.default_currency {
                    return Err(RiskAnalysisError::CurrencyMismatch {
                        expected: self.config.default_currency,
                        found: *currency,
                    });
                }
                (*value, *currency)
            }
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let residual_ale = residual_aro * residual_sle;

        let inherent_ale = match (inherent_likelihood, inherent_impact) {
            (
                Some(Likelihood::Quantitative {
                    value: il_val,
                    unit: il_unit,
                    ..
                }),
                Some(Impact::QuantitativeOverall {
                    value: ii_val,
                    currency: ii_curr,
                    ..
                }),
            ) => {
                if il_unit == &self.config.required_likelihood_unit && ii_curr == &currency {
                    *il_val * *ii_val
                } else if il_unit != &self.config.required_likelihood_unit {
                    residual_ale
                } else {
                    return Err(RiskAnalysisError::CurrencyMismatch {
                        expected: currency,
                        found: *ii_curr,
                    });
                }
            }
            _ => residual_ale,
        };

        Ok(AnalysisResult::Quantitative {
            inherent_risk_value: inherent_ale,
            residual_risk_value: residual_ale,
            currency,
            residual_likelihood: residual_aro,
            residual_impact: residual_sle,
            likelihood_unit,
        })
    }
}

#[derive(Debug, Clone)]
pub struct QuantitativeAnalyzer<C, R>
where
    C: ControlEffectivenessCalculator,
    R: RiskCalculator,
{
    effectiveness_calculator: C,
    risk_calculator: R,
}

impl<C, R> QuantitativeAnalyzer<C, R>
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

impl<C, R> RiskAnalyzer for QuantitativeAnalyzer<C, R>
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
    use std::collections::HashMap;

    fn create_test_context<'a>(controls: &'a HashMap<String, Control>) -> AnalysisContext<'a> {
        AnalysisContext {
            assets: HashMap::new(),
            threats: HashMap::new(),
            vulnerabilities: HashMap::new(),
            controls: controls.iter().map(|(k, v)| (k.clone(), v)).collect(),
        }
    }

    #[test]
    fn test_quantitative_analysis_ale_usd() {
        let config = AleCalculationConfig {
            default_currency: Currency::USD,
            required_likelihood_unit: LikelihoodUnit::EventsPerYear,
        };
        let effectiveness_calc = DefaultQuantitativeEffectivenessCalculator::default();
        let risk_calc = DefaultQuantitativeRiskCalculator::new(config);
        let analyzer = QuantitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let control_like = Control {
            id: "C002".to_string(),
            name: "Antivirus".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::QuantitativeOverall(0.75),
            tags: None,
        };
        let control_impact = Control {
            id: "C003".to_string(),
            name: "Backup".to_string(),
            description: "".to_string(),
            effectiveness: ControlEffectiveness::Detailed {
                likelihood_reduction: None,
                impact_reduction: Some(ControlEffectivenessValue::Quantitative(0.50)),
                effective_against_threats: None,
                effective_against_vulnerabilities: None,
            },
            tags: None,
        };
        let mut controls = HashMap::new();
        controls.insert(control_like.id.clone(), control_like);
        controls.insert(control_impact.id.clone(), control_impact);

        let scenario = RiskScenario {
            id: "R003-USD".to_string(),
            description: "Ransomware scenario USD".to_string(),
            asset_id: "A003".to_string(),
            threat_id: "T003".to_string(),
            vulnerability_id: "V003".to_string(),
            inherent_likelihood: Likelihood::Quantitative {
                value: 0.5,
                unit: LikelihoodUnit::EventsPerYear,
                confidence: None,
            },
            inherent_impact: Impact::QuantitativeOverall {
                value: 100_000.0,
                currency: Currency::USD,
                confidence: None,
            },
            applied_controls: vec!["C002".to_string(), "C003".to_string()],
            fair_factors: None,
            tags: None,
        };

        let context = create_test_context(&controls);

        let result = analyzer.analyze(&scenario, &context).unwrap();

        match result {
            AnalysisResult::Quantitative {
                inherent_risk_value,
                residual_risk_value,
                currency,
                residual_likelihood,
                residual_impact,
                likelihood_unit,
            } => {
                assert_eq!(currency, Currency::USD);
                assert_eq!(likelihood_unit, LikelihoodUnit::EventsPerYear);
                assert!(
                    (inherent_risk_value - 50_000.0).abs() < 1e-6,
                    "Inherent ALE {} != 50000",
                    inherent_risk_value
                );
                assert!(
                    (residual_likelihood - 0.125).abs() < 1e-6,
                    "Residual ARO {} != 0.125",
                    residual_likelihood
                );
                assert!(
                    (residual_impact - 50_000.0).abs() < 1e-6,
                    "Residual SLE {} != 50000",
                    residual_impact
                );
                assert!(
                    (residual_risk_value - 6_250.0).abs() < 1e-6,
                    "Residual ALE {} != 6250",
                    residual_risk_value
                );
            }
            _ => panic!("Expected Quantitative result"),
        }
    }

    #[test]
    fn test_quantitative_analysis_ale_eur() {
        let config = AleCalculationConfig {
            default_currency: Currency::EUR,
            required_likelihood_unit: LikelihoodUnit::EventsPerYear,
        };
        let effectiveness_calc = DefaultQuantitativeEffectivenessCalculator::default();
        let risk_calc = DefaultQuantitativeRiskCalculator::new(config);
        let analyzer = QuantitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let scenario = RiskScenario {
            id: "R003-EUR".to_string(),
            description: "Ransomware scenario EUR".to_string(),
            asset_id: "A003".to_string(),
            threat_id: "T003".to_string(),
            vulnerability_id: "V003".to_string(),
            inherent_likelihood: Likelihood::Quantitative {
                value: 0.2,
                unit: LikelihoodUnit::EventsPerYear,
                confidence: None,
            },
            inherent_impact: Impact::QuantitativeOverall {
                value: 80_000.0,
                currency: Currency::EUR,
                confidence: None,
            },
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };

        let controls = HashMap::new();
        let context = create_test_context(&controls);

        let result = analyzer.analyze(&scenario, &context).unwrap();

        match result {
            AnalysisResult::Quantitative {
                inherent_risk_value,
                residual_risk_value,
                currency,
                residual_likelihood,
                residual_impact,
                likelihood_unit,
            } => {
                assert_eq!(currency, Currency::EUR);
                assert_eq!(likelihood_unit, LikelihoodUnit::EventsPerYear);
                assert!((residual_likelihood - 0.2).abs() < 1e-6);
                assert!((residual_impact - 80_000.0).abs() < 1e-6);
                assert!((inherent_risk_value - 16_000.0).abs() < 1e-6);
                assert!((residual_risk_value - 16_000.0).abs() < 1e-6);
            }
            _ => panic!("Expected Quantitative result"),
        }
    }

    #[test]
    fn test_quantitative_analysis_wrong_likelihood_unit() {
        let config = AleCalculationConfig::default();
        let effectiveness_calc = DefaultQuantitativeEffectivenessCalculator::default();
        let risk_calc = DefaultQuantitativeRiskCalculator::new(config);
        let analyzer = QuantitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let scenario = RiskScenario {
            id: "R004".to_string(),
            description: "".to_string(),
            asset_id: "".to_string(),
            threat_id: "".to_string(),
            vulnerability_id: "".to_string(),
            inherent_likelihood: Likelihood::Quantitative {
                value: 0.1,
                unit: LikelihoodUnit::Probability,
                confidence: None,
            },
            inherent_impact: Impact::QuantitativeOverall {
                value: 5000.0,
                currency: Currency::USD,
                confidence: None,
            },
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };
        let controls = HashMap::new();
        let context = create_test_context(&controls);
        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_err());
        match result.unwrap_err() {
            RiskAnalysisError::InvalidInput(msg) => {
                assert!(msg.contains("requires LikelihoodUnit::EventsPerYear"));
            }
            e => panic!("Expected InvalidInput error, got {:?}", e),
        }
    }

    #[test]
    fn test_quantitative_analysis_currency_mismatch() {
        let config = AleCalculationConfig {
            default_currency: Currency::EUR,
            ..Default::default()
        };
        let effectiveness_calc = DefaultQuantitativeEffectivenessCalculator::default();
        let risk_calc = DefaultQuantitativeRiskCalculator::new(config);
        let analyzer = QuantitativeAnalyzer::new(effectiveness_calc, risk_calc);

        let scenario = RiskScenario {
            id: "R006-Mismatch".to_string(),
            description: "".to_string(),
            asset_id: "".to_string(),
            threat_id: "".to_string(),
            vulnerability_id: "".to_string(),
            inherent_likelihood: Likelihood::Quantitative {
                value: 0.1,
                unit: LikelihoodUnit::EventsPerYear,
                confidence: None,
            },
            inherent_impact: Impact::QuantitativeOverall {
                value: 5000.0,
                currency: Currency::USD,
                confidence: None,
            },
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
            RiskAnalysisError::CurrencyMismatch {
                expected: Currency::EUR,
                found: Currency::USD
            }
        ));
    }
}
