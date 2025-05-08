// File: examples/qualitative_analysis.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use riskcalc::{
    AnalysisContext, Asset, AssetValue, ConfigurableQualitativeEffectivenessCalculator, Control,
    ControlEffectiveness, DefaultQualitativeRiskCalculator, Impact, Likelihood,
    QualitativeAnalyzer, QualitativeLevel, QualitativePolicy, Result, RiskAnalyzer, RiskScenario,
    Threat, ThreatActorType, ThreatMotivation, Vulnerability,
};
use std::collections::HashMap;

fn main() -> Result<()> {
    let asset = Asset {
        id: "ASSET001".to_string(),
        name: "Customer Database".to_string(),
        description: "Stores sensitive customer information.".to_string(),
        value: AssetValue::QualitativeOverall(QualitativeLevel::High),
        tags: Some(vec!["PII".to_string(), "Critical".to_string()]),
    };

    let threat = Threat {
        id: "THREAT001".to_string(),
        name: "External Hacker".to_string(),
        description: "Unauthorized access attempt from outside.".to_string(),
        actor_type: Some(ThreatActorType::External),
        motivation: Some(ThreatMotivation::Financial),
        capability: Some(QualitativeLevel::Medium),
        tags: None,
    };

    let vulnerability = Vulnerability {
        id: "VULN001".to_string(),
        name: "SQL Injection".to_string(),
        description: "Allows attackers to execute arbitrary SQL commands.".to_string(),
        affected_assets: vec![asset.id.clone()],
        cvss: None,
        tags: Some(vec!["Web Application".to_string()]),
    };

    let control = Control {
        id: "CTRL001".to_string(),
        name: "Web Application Firewall (WAF)".to_string(),
        description: "Filters malicious web traffic.".to_string(),
        effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
        tags: Some(vec!["Network Security".to_string()]),
    };

    let policy = QualitativePolicy::default_policy()?;
    let risk_matrix = policy.build_risk_matrix()?;

    let scenario = RiskScenario {
        id: "RISK001".to_string(),
        description: "External hacker exploits SQL Injection to access Customer DB".to_string(),
        asset_id: asset.id.clone(),
        threat_id: threat.id.clone(),
        vulnerability_id: vulnerability.id.clone(),
        inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::High),
        inherent_impact: Impact::QualitativeOverall(QualitativeLevel::High),
        applied_controls: vec![control.id.clone()],
        fair_factors: None,
        tags: Some(vec!["Data Breach".to_string()]),
    };

    let effectiveness_calc = ConfigurableQualitativeEffectivenessCalculator::new(&policy);
    let risk_calc = DefaultQualitativeRiskCalculator::new(risk_matrix);
    let analyzer = QualitativeAnalyzer::new(effectiveness_calc, risk_calc);

    let mut assets = HashMap::new();
    assets.insert(asset.id.clone(), &asset);

    let mut threats = HashMap::new();
    threats.insert(threat.id.clone(), &threat);

    let mut vulnerabilities = HashMap::new();
    vulnerabilities.insert(vulnerability.id.clone(), &vulnerability);

    let mut controls = HashMap::new();
    controls.insert(control.id.clone(), &control);

    let context = AnalysisContext {
        assets,
        threats,
        vulnerabilities,
        controls,
    };

    let result = analyzer.analyze(&scenario, &context)?;

    println!("--- Qualitative Analysis Example ---");
    println!("Risk Scenario: {}", scenario.description);
    println!("Analysis Result: {:?}", result);

    if let riskcalc::AnalysisResult::Qualitative {
        inherent_risk,
        residual_risk,
        likelihood,
        impact,
    } = result
    {
        println!("\nInterpretation:");
        println!(" - Inherent Risk Level: {:?}", inherent_risk);
        println!(" - Residual Likelihood Level: {:?}", likelihood);
        println!(" - Residual Impact Level: {:?}", impact);
        println!(" - Residual Risk Level: {:?}", residual_risk);
    }

    Ok(())
}
