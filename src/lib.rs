// File: src/lib.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

pub use core::{
    AnalysisResult, Asset, AssetValue, CiaLevel, CiaValue, Control, ControlEffectiveness,
    ControlEffectivenessValue, Currency, CvssProvider, CvssV3_1, Impact, Likelihood,
    LikelihoodUnit, QualitativeLevel, RiskScenario, Threat, ThreatActorType, ThreatMotivation,
    Vulnerability,
};
pub use error::{Result, RiskAnalysisError};
pub use fair::{
    FairAnalyzer, FairControlEffectivenessCalculator, FairDistribution, FairFactors,
    FairRiskCalculator, FairRiskResult, FairSimulationConfig, LogNormalData, PertData, UniformData,
};

pub use cvss::{CvssRiskAnalyzer, CvssScoreMapping};
pub use effectiveness_models::DiminishingReturnsEffectivenessCalculator;
pub use policy::{ControlWeightingRule, QualitativePolicy};
pub use qualitative::{
    ConfigurableQualitativeEffectivenessCalculator, DefaultQualitativeRiskCalculator,
    QualitativeAnalyzer, RiskMatrix,
};
pub use quantitative::{
    AleCalculationConfig, DefaultQuantitativeEffectivenessCalculator,
    DefaultQuantitativeRiskCalculator, QuantitativeAnalyzer,
};
pub use traits::{AnalysisContext, ControlEffectivenessCalculator, RiskAnalyzer, RiskCalculator};

pub mod core;
mod cvss;
mod effectiveness_models;
mod error;
mod fair;
pub mod policy;
mod qualitative;
mod quantitative;
mod traits;

#[cfg(test)]
mod lib_tests {

    #[test]
    fn it_works() {
        assert_eq!(2 + 2, 4);
    }
}
