// File: src/error.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use thiserror::Error;

#[derive(Error, Debug, PartialEq, Clone)]
pub enum RiskAnalysisError {
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Calculation error: {0}")]
    CalculationError(String),
    #[error("Missing data: Required data '{0}' was not found")]
    MissingData(String),
    #[error("Unsupported analysis type or data format for the chosen analyzer")]
    UnsupportedAnalysisType,
    #[error("Configuration error: {0}")]
    ConfigurationError(String),
    #[error("Lookup error: Failed to find item with ID '{0}'")]
    LookupError(String),
    #[error("FAIR analysis error: {0}")]
    FairAnalysisError(String),
    #[error("FAIR data error: {0}")]
    FairDataError(super::fair::FairDataError),
    #[error("Control effectiveness calculation error: {0}")]
    ControlEffectivenessError(String),
    #[error("Currency mismatch: Expected {expected:?}, found {found:?}")]
    CurrencyMismatch {
        expected: super::core::Currency,
        found: super::core::Currency,
    },
    #[error("Unsupported calculation for the current context: {0}")]
    UnsupportedCalculation(String),
}

pub type Result<T> = std::result::Result<T, RiskAnalysisError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Currency;
    use crate::fair::FairDataError;

    #[test]
    fn test_error_display_formatting() {
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::InvalidInput("Missing field".to_string())
            ),
            "Invalid input: Missing field"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::CalculationError("Division by zero".to_string())
            ),
            "Calculation error: Division by zero"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::MissingData("Asset Value".to_string())
            ),
            "Missing data: Required data 'Asset Value' was not found"
        );
        assert_eq!(
            format!("{}", RiskAnalysisError::UnsupportedAnalysisType),
            "Unsupported analysis type or data format for the chosen analyzer"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::ConfigurationError("Invalid threshold".to_string())
            ),
            "Configuration error: Invalid threshold"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::LookupError("Asset-123".to_string())
            ),
            "Lookup error: Failed to find item with ID 'Asset-123'"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::FairAnalysisError("Simulation failed".to_string())
            ),
            "FAIR analysis error: Simulation failed"
        );

        let fair_data_err = FairDataError::MissingFactor {
            factor_name: "TEF".to_string(),
        };
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::FairDataError(fair_data_err.clone())
            ),
            "FAIR data error: Missing required FAIR factor: TEF"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::ControlEffectivenessError("Invalid range".to_string())
            ),
            "Control effectiveness calculation error: Invalid range"
        );
        assert_eq!(
            format!(
                "{}",
                RiskAnalysisError::CurrencyMismatch {
                    expected: Currency::USD,
                    found: Currency::EUR
                }
            ),
            "Currency mismatch: Expected USD, found EUR"
        );
    }

    #[test]
    fn test_error_equality_and_clone() {
        let err1 = RiskAnalysisError::InvalidInput("Test".to_string());
        let err1_clone = err1.clone();
        let err2 = RiskAnalysisError::InvalidInput("Different".to_string());
        let err3 = RiskAnalysisError::CalculationError("Test".to_string());

        assert_eq!(err1, err1_clone);
        assert_ne!(err1, err2);
        assert_ne!(err1, err3);

        assert_eq!(err1.clone(), err1_clone);

        let curr_err1 = RiskAnalysisError::CurrencyMismatch {
            expected: Currency::USD,
            found: Currency::EUR,
        };
        let curr_err1_clone = curr_err1.clone();
        let curr_err2 = RiskAnalysisError::CurrencyMismatch {
            expected: Currency::EUR,
            found: Currency::USD,
        };
        let curr_err3 = RiskAnalysisError::CurrencyMismatch {
            expected: Currency::USD,
            found: Currency::GBP,
        };

        assert_eq!(curr_err1, curr_err1_clone);
        assert_ne!(curr_err1, curr_err2);
        assert_ne!(curr_err1, curr_err3);

        let fair_data_err1 = FairDataError::MissingFactor {
            factor_name: "TEF".to_string(),
        };
        let fair_data_err2 = FairDataError::InvalidParameters {
            dist_name: "PERT".to_string(),
            message: "Invalid mean".to_string(),
        };
        let err_fair1 = RiskAnalysisError::FairDataError(fair_data_err1.clone());
        let err_fair1_clone = err_fair1.clone();
        let err_fair2 = RiskAnalysisError::FairDataError(fair_data_err1.clone());
        let err_fair3 = RiskAnalysisError::FairDataError(fair_data_err2.clone());

        assert_eq!(err_fair1, err_fair1_clone);
        assert_eq!(err_fair1, err_fair2);
        assert_ne!(err_fair1, err_fair3);
    }
}
