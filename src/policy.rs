// File: src/policy.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use crate::core::QualitativeLevel;
use crate::error::{Result, RiskAnalysisError};
use crate::qualitative::RiskMatrix;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq /*, Serialize, Deserialize */)]
pub struct ControlWeightingRule {
    pub effectiveness_level: QualitativeLevel,

    pub likelihood_reduction_steps: u32,

    pub impact_reduction_steps: u32,
}

#[derive(Debug, Clone /*, Serialize, Deserialize */)]
pub struct QualitativePolicy {
    pub risk_matrix_definition: HashMap<(QualitativeLevel, QualitativeLevel), QualitativeLevel>,

    pub control_weighting_rules: Vec<ControlWeightingRule>,
}

impl QualitativePolicy {
    pub fn new(
        risk_matrix_definition: HashMap<(QualitativeLevel, QualitativeLevel), QualitativeLevel>,
        control_weighting_rules: Vec<ControlWeightingRule>,
    ) -> Result<Self> {
        if risk_matrix_definition.is_empty() {
            return Err(RiskAnalysisError::ConfigurationError(
                "Risk matrix definition cannot be empty.".to_string(),
            ));
        }

        Ok(Self {
            risk_matrix_definition,
            control_weighting_rules,
        })
    }

    pub fn build_risk_matrix(&self) -> Result<RiskMatrix> {
        RiskMatrix::new(self.risk_matrix_definition.clone())
    }

    pub fn get_weighting_rule(&self, level: QualitativeLevel) -> Option<&ControlWeightingRule> {
        self.control_weighting_rules
            .iter()
            .find(|r| r.effectiveness_level == level)
    }

    pub fn default_policy() -> Result<Self> {
        let mut matrix_def = HashMap::new();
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
                matrix_def.insert((*likelihood, *impact), levels[risk_idx]);
            }
        }

        let weighting_rules = vec![
            ControlWeightingRule {
                effectiveness_level: QualitativeLevel::VeryHigh,
                likelihood_reduction_steps: 2,
                impact_reduction_steps: 0,
            },
            ControlWeightingRule {
                effectiveness_level: QualitativeLevel::High,
                likelihood_reduction_steps: 1,
                impact_reduction_steps: 0,
            },
        ];

        Self::new(matrix_def, weighting_rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_policy_creation() {
        let policy = QualitativePolicy::default_policy().unwrap();
        assert!(!policy.risk_matrix_definition.is_empty());
        assert!(!policy.control_weighting_rules.is_empty());
        assert!(policy.build_risk_matrix().is_ok());
    }

    #[test]
    fn test_get_weighting_rule() {
        let policy = QualitativePolicy::default_policy().unwrap();

        let rule_high = policy.get_weighting_rule(QualitativeLevel::High);
        assert!(rule_high.is_some());
        assert_eq!(rule_high.unwrap().likelihood_reduction_steps, 1);

        let rule_vh = policy.get_weighting_rule(QualitativeLevel::VeryHigh);
        assert!(rule_vh.is_some());
        assert_eq!(rule_vh.unwrap().likelihood_reduction_steps, 2);

        let rule_medium = policy.get_weighting_rule(QualitativeLevel::Medium);
        assert!(rule_medium.is_none());

        let rule_low = policy.get_weighting_rule(QualitativeLevel::Low);
        assert!(rule_low.is_none());
    }

    #[test]
    fn test_empty_matrix_error() {
        let result = QualitativePolicy::new(HashMap::new(), vec![]);
        assert!(result.is_err());
        match result.unwrap_err() {
            RiskAnalysisError::ConfigurationError(msg) => {
                assert!(msg.contains("Risk matrix definition cannot be empty"))
            }
            _ => panic!("Expected ConfigurationError"),
        }
    }
}
