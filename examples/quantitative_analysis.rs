// File: examples/quantitative_analysis.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use riskcalc::{
    AleCalculationConfig, AnalysisContext, AnalysisResult, Asset, AssetValue, Control,
    ControlEffectiveness, ControlEffectivenessValue, Currency,
    DefaultQuantitativeEffectivenessCalculator, DefaultQuantitativeRiskCalculator, Impact,
    Likelihood, LikelihoodUnit, QuantitativeAnalyzer, Result, RiskAnalyzer, RiskScenario, Threat,
    ThreatActorType, ThreatMotivation, Vulnerability,
};
use std::collections::HashMap;

fn main() -> Result<()> {
    let asset = Asset {
        id: "ASSET002".to_string(),
        name: "Payment Processing System".to_string(),
        description: "Handles online payments.".to_string(),

        value: AssetValue::QuantitativeOverall {
            value: 500_000.0,
            currency: Currency::USD,
        },
        tags: Some(vec!["Financial".to_string(), "Critical".to_string()]),
    };

    let threat = Threat {
        id: "THREAT002".to_string(),
        name: "Ransomware Attack".to_string(),
        description: "Encrypts systems and demands ransom.".to_string(),
        actor_type: Some(ThreatActorType::External),
        motivation: Some(ThreatMotivation::Financial),
        capability: None,
        tags: Some(vec!["Malware".to_string()]),
    };

    let vulnerability = Vulnerability {
        id: "VULN002".to_string(),
        name: "Unpatched Server OS".to_string(),
        description: "Known vulnerability in the operating system.".to_string(),
        affected_assets: vec![asset.id.clone()],
        cvss: None,
        tags: Some(vec!["Operating System".to_string()]),
    };

    let control_patching = Control {
        id: "CTRL002".to_string(),
        name: "Regular Patching".to_string(),
        description: "Applies security patches promptly.".to_string(),

        effectiveness: ControlEffectiveness::QuantitativeOverall(0.80),
        tags: Some(vec!["Vulnerability Management".to_string()]),
    };

    let control_backups = Control {
        id: "CTRL003".to_string(),
        name: "Offline Backups".to_string(),
        description: "Regularly tested offline backups.".to_string(),
        effectiveness: ControlEffectiveness::Detailed {
            likelihood_reduction: None,

            impact_reduction: Some(ControlEffectivenessValue::Quantitative(0.60)),
            effective_against_threats: Some(vec![threat.id.clone()]),
            effective_against_vulnerabilities: None,
        },
        tags: Some(vec!["Disaster Recovery".to_string()]),
    };

    let ale_config = AleCalculationConfig {
        default_currency: Currency::USD,
        required_likelihood_unit: LikelihoodUnit::EventsPerYear,
    };

    let scenario = RiskScenario {
        id: "RISK002".to_string(),
        description: "Ransomware encrypts Payment Processing System via unpatched OS".to_string(),
        asset_id: asset.id.clone(),
        threat_id: threat.id.clone(),
        vulnerability_id: vulnerability.id.clone(),

        inherent_likelihood: Likelihood::Quantitative {
            value: 0.2,
            unit: LikelihoodUnit::EventsPerYear,
            confidence: None,
        },

        inherent_impact: Impact::QuantitativeOverall {
            value: 150_000.0,
            currency: Currency::USD,
            confidence: None,
        },
        applied_controls: vec![control_patching.id.clone(), control_backups.id.clone()],
        fair_factors: None,
        tags: Some(vec!["Business Disruption".to_string()]),
    };

    let effectiveness_calc = DefaultQuantitativeEffectivenessCalculator::default();
    let risk_calc = DefaultQuantitativeRiskCalculator::new(ale_config);
    let analyzer = QuantitativeAnalyzer::new(effectiveness_calc, risk_calc);

    let mut assets = HashMap::new();
    assets.insert(asset.id.clone(), &asset);

    let mut threats = HashMap::new();
    threats.insert(threat.id.clone(), &threat);

    let mut vulnerabilities = HashMap::new();
    vulnerabilities.insert(vulnerability.id.clone(), &vulnerability);

    let mut controls = HashMap::new();
    controls.insert(control_patching.id.clone(), &control_patching);
    controls.insert(control_backups.id.clone(), &control_backups);

    let context = AnalysisContext {
        assets,
        threats,
        vulnerabilities,
        controls,
    };

    let result = analyzer.analyze(&scenario, &context)?;

    println!("--- Quantitative Analysis (ALE) Example ---");
    println!("Risk Scenario: {}", scenario.description);
    println!("Analysis Result: {:?}", result);

    if let AnalysisResult::Quantitative {
        inherent_risk_value,
        residual_risk_value,
        currency,
        residual_likelihood,
        residual_impact,
        likelihood_unit,
    } = result
    {
        println!("\nInterpretation:");
        println!(" - Currency: {}", currency);
        println!(" - Likelihood Unit: {:?}", likelihood_unit);
        println!(" - Inherent ALE: {:.2}", inherent_risk_value);
        println!(" - Residual ARO: {:.3}", residual_likelihood);
        println!(" - Residual SLE: {:.2}", residual_impact);
        println!(" - Residual ALE: {:.2}", residual_risk_value);
    }

    Ok(())
}
