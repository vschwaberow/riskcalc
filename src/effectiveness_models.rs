// File: src/effectiveness_models.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use crate::core::{Control, ControlEffectiveness, ControlEffectivenessValue, Impact, Likelihood};
use crate::error::{Result, RiskAnalysisError};
use crate::traits::{AnalysisContext, ControlEffectivenessCalculator};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct DiminishingReturnsEffectivenessCalculator {
    decay_factor: f64,
    grouping_tag_key: Option<String>,
}

impl DiminishingReturnsEffectivenessCalculator {
    pub fn new(decay_factor: f64, grouping_tag_key: Option<String>) -> Result<Self> {
        if !(0.0..=1.0).contains(&decay_factor) {
            Err(RiskAnalysisError::ConfigurationError(format!(
                "Decay factor must be between 0.0 and 1.0, got {}",
                decay_factor
            )))
        } else {
            Ok(Self {
                decay_factor,
                grouping_tag_key,
            })
        }
    }

    fn get_group_key(&self, control: &Control) -> String {
        match &self.grouping_tag_key {
            Some(key) => {
                if control
                    .tags
                    .as_ref()
                    .map_or(false, |tags| tags.contains(key))
                {
                    key.clone()
                } else {
                    "default_group".to_string()
                }
            }
            None => "default_group".to_string(),
        }
    }

    fn get_factor(control: &Control, for_likelihood: bool) -> Result<Option<f64>> {
        let factor_opt = match &control.effectiveness {
            ControlEffectiveness::QuantitativeOverall(eff) if for_likelihood => Some(*eff),
            ControlEffectiveness::Detailed {
                likelihood_reduction: Some(ControlEffectivenessValue::Quantitative(eff)),
                ..
            } if for_likelihood => Some(*eff),
            ControlEffectiveness::Detailed {
                impact_reduction: Some(ControlEffectivenessValue::Quantitative(eff)),
                ..
            } if !for_likelihood => Some(*eff),
            _ => None,
        };

        if let Some(factor) = factor_opt {
            if !(0.0..=1.0).contains(&factor) {
                return Err(RiskAnalysisError::InvalidInput(format!(
                    "Control '{}' has invalid quantitative {} effectiveness factor: {}. Must be between 0.0 and 1.0.",
                    control.id,
                    if for_likelihood {
                        "likelihood"
                    } else {
                        "impact"
                    },
                    factor
                )));
            }
            Ok(Some(factor))
        } else {
            Ok(None)
        }
    }

    fn apply_diminishing_returns(&self, factors: &[f64]) -> f64 {
        let mut group_reduction_factor = 1.0;
        let mut current_decay = 1.0;
        for &factor in factors {
            group_reduction_factor *= 1.0 - (factor * current_decay);

            current_decay *= self.decay_factor;
        }
        group_reduction_factor
    }
}

impl ControlEffectivenessCalculator for DiminishingReturnsEffectivenessCalculator {
    fn calculate_residual_likelihood(
        &self,
        inherent_likelihood: &Likelihood,
        controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Likelihood> {
        let (inherent_value, unit, confidence) = match inherent_likelihood {
            Likelihood::Quantitative {
                value,
                unit,
                confidence,
            } => (*value, unit.clone(), *confidence),
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let mut groups: HashMap<String, Vec<f64>> = HashMap::new();
        for control in controls {
            if let Some(factor) = Self::get_factor(control, true)? {
                let group_key = self.get_group_key(control);
                groups.entry(group_key).or_default().push(factor);
            }
        }

        let mut overall_reduction_factor = 1.0;
        for (_group_key, factors) in groups.iter_mut() {
            factors.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));

            let group_reduction = self.apply_diminishing_returns(factors);

            overall_reduction_factor *= group_reduction;
        }

        let residual_value = (inherent_value * overall_reduction_factor).max(0.0);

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
        let (inherent_value, currency, confidence) = match inherent_impact {
            Impact::QuantitativeOverall {
                value,
                currency,
                confidence,
            } => (*value, *currency, *confidence),
            _ => return Err(RiskAnalysisError::UnsupportedAnalysisType),
        };

        let mut groups: HashMap<String, Vec<f64>> = HashMap::new();
        for control in controls {
            if let Some(factor) = Self::get_factor(control, false)? {
                let group_key = self.get_group_key(control);
                groups.entry(group_key).or_default().push(factor);
            }
        }

        let mut overall_reduction_factor = 1.0;
        for (_group_key, factors) in groups.iter_mut() {
            factors.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
            let group_reduction = self.apply_diminishing_returns(factors);
            overall_reduction_factor *= group_reduction;
        }

        let residual_value = (inherent_value * overall_reduction_factor).max(0.0);

        Ok(Impact::QuantitativeOverall {
            value: residual_value,
            currency,
            confidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        Control, ControlEffectiveness, ControlEffectivenessValue, Currency, Impact, Likelihood,
        LikelihoodUnit,
    };
    use crate::traits::AnalysisContext;

    fn create_control(
        id: &str,
        likelihood_eff: Option<f64>,
        impact_eff: Option<f64>,
        tags: Option<Vec<String>>,
    ) -> Control {
        let effectiveness = match (likelihood_eff, impact_eff) {
            (Some(l), Some(i)) => ControlEffectiveness::Detailed {
                likelihood_reduction: Some(ControlEffectivenessValue::Quantitative(l)),
                impact_reduction: Some(ControlEffectivenessValue::Quantitative(i)),
                effective_against_threats: None,
                effective_against_vulnerabilities: None,
            },
            (Some(l), None) => ControlEffectiveness::Detailed {
                likelihood_reduction: Some(ControlEffectivenessValue::Quantitative(l)),
                impact_reduction: None,
                effective_against_threats: None,
                effective_against_vulnerabilities: None,
            },
            (None, Some(i)) => ControlEffectiveness::Detailed {
                likelihood_reduction: None,
                impact_reduction: Some(ControlEffectivenessValue::Quantitative(i)),
                effective_against_threats: None,
                effective_against_vulnerabilities: None,
            },

            (None, None) => {
                ControlEffectiveness::QualitativeOverall(crate::core::QualitativeLevel::VeryLow)
            }
        };
        Control {
            id: id.to_string(),
            name: format!("Control {}", id),
            description: "".to_string(),
            effectiveness,
            tags,
        }
    }

    const DECAY: f64 = 0.5;

    #[test]
    fn test_diminishing_returns_no_grouping() {
        let calc = DiminishingReturnsEffectivenessCalculator::new(DECAY, None).unwrap();
        let c1 = create_control("C1", Some(0.8), None, None);
        let c2 = create_control("C2", Some(0.6), None, None);
        let c3 = create_control("C3", Some(0.5), None, None);
        let controls = vec![&c1, &c2, &c3];
        let inherent_likelihood = Likelihood::Quantitative {
            value: 100.0,
            unit: LikelihoodUnit::EventsPerYear,
            confidence: None,
        };

        let residual = calc
            .calculate_residual_likelihood(
                &inherent_likelihood,
                &controls,
                &AnalysisContext::default(),
            )
            .unwrap();

        match residual {
            Likelihood::Quantitative { value, .. } => assert!(
                (value - 12.25).abs() < 1e-9,
                "Expected 12.25, got {}",
                value
            ),
            _ => panic!("Wrong likelihood type"),
        }
    }

    #[test]
    fn test_diminishing_returns_with_grouping() {
        let group_tag = "Preventive".to_string();
        let calc =
            DiminishingReturnsEffectivenessCalculator::new(DECAY, Some(group_tag.clone())).unwrap();

        let c1 = create_control(
            "C1",
            Some(0.8),
            None,
            Some(vec![group_tag.clone(), "Firewall".to_string()]),
        );
        let c2 = create_control("C2", Some(0.6), None, Some(vec![group_tag.clone()]));

        let c3 = create_control("C3", Some(0.5), None, Some(vec!["Detective".to_string()]));

        let c4 = create_control("C4", Some(0.4), None, None);

        let controls = vec![&c1, &c2, &c3, &c4];
        let inherent_likelihood = Likelihood::Quantitative {
            value: 100.0,
            unit: LikelihoodUnit::EventsPerYear,
            confidence: None,
        };

        let residual = calc
            .calculate_residual_likelihood(
                &inherent_likelihood,
                &controls,
                &AnalysisContext::default(),
            )
            .unwrap();

        match residual {
            Likelihood::Quantitative { value, .. } => {
                assert!((value - 5.6).abs() < 1e-9, "Expected 5.6, got {}", value)
            }
            _ => panic!("Wrong likelihood type"),
        }
    }

    #[test]
    fn test_diminishing_returns_impact() {
        let calc = DiminishingReturnsEffectivenessCalculator::new(DECAY, None).unwrap();

        let c1 = create_control("C1", None, Some(0.7), None);
        let c2 = create_control("C2", None, Some(0.4), None);
        let c3 = create_control("C3", Some(0.9), None, None);
        let controls = vec![&c1, &c2, &c3];
        let inherent_impact = Impact::QuantitativeOverall {
            value: 1000.0,
            currency: Currency::USD,
            confidence: None,
        };

        let residual = calc
            .calculate_residual_impact(&inherent_impact, &controls, &AnalysisContext::default())
            .unwrap();

        match residual {
            Impact::QuantitativeOverall { value, .. } => assert!(
                (value - 240.0).abs() < 1e-9,
                "Expected 240.0, got {}",
                value
            ),
            _ => panic!("Wrong impact type"),
        }
    }

    #[test]
    fn test_invalid_decay_factor() {
        let result = DiminishingReturnsEffectivenessCalculator::new(1.5, None);
        assert!(matches!(
            result,
            Err(RiskAnalysisError::ConfigurationError(_))
        ));
        let result = DiminishingReturnsEffectivenessCalculator::new(-0.1, None);
        assert!(matches!(
            result,
            Err(RiskAnalysisError::ConfigurationError(_))
        ));
    }

    #[test]
    fn test_invalid_effectiveness_factor() {
        let calc = DiminishingReturnsEffectivenessCalculator::new(DECAY, None).unwrap();
        let c_invalid = create_control("C_invalid", Some(1.2), None, None);
        let controls = vec![&c_invalid];
        let inherent_likelihood = Likelihood::Quantitative {
            value: 100.0,
            unit: LikelihoodUnit::EventsPerYear,
            confidence: None,
        };

        let result = calc.calculate_residual_likelihood(
            &inherent_likelihood,
            &controls,
            &AnalysisContext::default(),
        );
        assert!(matches!(result, Err(RiskAnalysisError::InvalidInput(_))));
        assert!(result.unwrap_err().to_string().contains("factor: 1.2"));
    }

    #[test]
    fn test_tag_presence_grouping() {
        let group_tag = "SpecificTag".to_string();
        let calc =
            DiminishingReturnsEffectivenessCalculator::new(DECAY, Some(group_tag.clone())).unwrap();

        let c1 = create_control("C1", Some(0.8), None, Some(vec![group_tag.clone()]));
        let c2 = create_control("C2", Some(0.6), None, Some(vec!["OtherTag".to_string()]));
        let c3 = create_control("C3", Some(0.4), None, None);

        let controls = vec![&c1, &c2, &c3];
        let inherent_likelihood = Likelihood::Quantitative {
            value: 100.0,
            unit: LikelihoodUnit::EventsPerYear,
            confidence: None,
        };

        let residual = calc
            .calculate_residual_likelihood(
                &inherent_likelihood,
                &controls,
                &AnalysisContext::default(),
            )
            .unwrap();

        match residual {
            Likelihood::Quantitative { value, .. } => {
                assert!((value - 6.4).abs() < 1e-9, "Expected 6.4, got {}", value)
            }
            _ => panic!("Wrong likelihood type"),
        }
    }
}
