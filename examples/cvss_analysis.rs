// File: examples/cvss_analysis.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use std::collections::HashMap;

use riskcalc::{
    AnalysisContext, AnalysisResult, ConfigurableQualitativeEffectivenessCalculator, Control,
    ControlEffectiveness, CvssRiskAnalyzer, CvssScoreMapping, CvssV3_1, Impact, Likelihood,
    QualitativeLevel, QualitativePolicy, RiskAnalyzer, RiskScenario, Vulnerability,
};

fn main() {
    println!("--- CVSS Risk Analysis Example ---");

    let vuln_high = Vulnerability {
        id: "V-HIGH-001".to_string(),
        name: "High Severity Vulnerability".to_string(),
        description: "A vulnerability with a CVSS score of 8.5".to_string(),
        affected_assets: vec!["ASSET-CRITICAL".to_string()],
        cvss: Some(Box::new(CvssV3_1 {
            score: 8.5,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L".to_string(),
        })),
        tags: None,
    };

    let vuln_critical = Vulnerability {
        id: "V-CRIT-001".to_string(),
        name: "Critical Severity Vulnerability".to_string(),
        description: "A vulnerability with a CVSS score of 9.8".to_string(),
        affected_assets: vec!["ASSET-CRITICAL".to_string()],
        cvss: Some(Box::new(CvssV3_1 {
            score: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".to_string(),
        })),
        tags: None,
    };

    let control_medium = Control {
        id: "C-MEDIUM-01".to_string(),
        name: "Basic Firewall".to_string(),
        description: "Standard firewall rules".to_string(),
        effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::Medium),
        tags: None,
    };

    let control_high = Control {
        id: "C-HIGH-01".to_string(),
        name: "Advanced IPS".to_string(),
        description: "Intrusion Prevention System".to_string(),
        effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
        tags: None,
    };

    let mut vulnerabilities = HashMap::new();
    vulnerabilities.insert(vuln_high.id.clone(), &vuln_high);
    vulnerabilities.insert(vuln_critical.id.clone(), &vuln_critical);

    let mut controls = HashMap::new();
    controls.insert(control_medium.id.clone(), &control_medium);
    controls.insert(control_high.id.clone(), &control_high);

    let context = AnalysisContext {
        assets: HashMap::new(),
        threats: HashMap::new(),
        vulnerabilities,
        controls,
    };

    let mut matrix_mapping = HashMap::new();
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
            matrix_mapping.insert((*likelihood, *impact), levels[risk_idx]);
        }
    }

    let policy = QualitativePolicy::default_policy().expect("Failed to create default policy");
    let risk_matrix = policy
        .build_risk_matrix()
        .expect("Failed to build matrix from policy");

    let effectiveness_calculator = ConfigurableQualitativeEffectivenessCalculator::new(&policy);

    let cvss_analyzer = CvssRiskAnalyzer::new(&effectiveness_calculator, &risk_matrix, None);

    let scenario1 = RiskScenario {
        id: "RS-CVSS-01".to_string(),
        description: "High CVSS vulnerability with no controls applied".to_string(),
        asset_id: "ASSET-CRITICAL".to_string(),
        threat_id: "THREAT-GENERIC".to_string(),
        vulnerability_id: "V-HIGH-001".to_string(),

        inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
        inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Low),
        applied_controls: vec![],
        fair_factors: None,
        tags: Some(vec!["cvss_example".to_string()]),
    };

    let scenario2 = RiskScenario {
        id: "RS-CVSS-02".to_string(),
        description: "Critical CVSS vulnerability with medium control".to_string(),
        asset_id: "ASSET-CRITICAL".to_string(),
        threat_id: "THREAT-GENERIC".to_string(),
        vulnerability_id: "V-CRIT-001".to_string(),

        inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
        inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Low),
        applied_controls: vec!["C-MEDIUM-01".to_string()],
        fair_factors: None,
        tags: Some(vec!["cvss_example".to_string()]),
    };

    let scenario3 = RiskScenario {
        id: "RS-CVSS-03".to_string(),
        description: "Critical CVSS vulnerability with high control".to_string(),
        asset_id: "ASSET-CRITICAL".to_string(),
        threat_id: "THREAT-GENERIC".to_string(),
        vulnerability_id: "V-CRIT-001".to_string(),

        inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
        inherent_impact: Impact::QualitativeOverall(QualitativeLevel::Low),
        applied_controls: vec!["C-HIGH-01".to_string()],
        fair_factors: None,
        tags: Some(vec!["cvss_example".to_string()]),
    };

    println!("\nAnalyzing Scenario 1 (High CVSS, No Controls)...");
    match cvss_analyzer.analyze(&scenario1, &context) {
        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood,
            impact,
        }) => {
            println!("  Inherent Risk: {:?}", inherent_risk);
            println!("  Residual Risk: {:?}", residual_risk);
            println!("  Residual Likelihood: {:?}", likelihood);
            println!("  Residual Impact: {:?}", impact);
        }
        Ok(other) => println!("  Unexpected analysis result type: {:?}", other),
        Err(e) => println!("  Analysis failed: {}", e),
    }

    println!("\nAnalyzing Scenario 2 (Critical CVSS, Medium Control)...");
    match cvss_analyzer.analyze(&scenario2, &context) {
        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood,
            impact,
        }) => {
            println!("  Inherent Risk: {:?}", inherent_risk);
            println!("  Residual Risk: {:?}", residual_risk);
            println!("  Residual Likelihood: {:?}", likelihood);
            println!("  Residual Impact: {:?}", impact);
        }
        Ok(other) => println!("  Unexpected analysis result type: {:?}", other),
        Err(e) => println!("  Analysis failed: {}", e),
    }

    println!("\nAnalyzing Scenario 3 (Critical CVSS, High Control)...");
    match cvss_analyzer.analyze(&scenario3, &context) {
        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood,
            impact,
        }) => {
            println!("  Inherent Risk: {:?}", inherent_risk);
            println!("  Residual Risk: {:?}", residual_risk);
            println!("  Residual Likelihood: {:?}", likelihood);
            println!("  Residual Impact: {:?}", impact);
        }
        Ok(other) => println!("  Unexpected analysis result type: {:?}", other),
        Err(e) => println!("  Analysis failed: {}", e),
    }

    println!("\n--- Analysis with Custom CVSS Mapping ---");
    let custom_mapping = CvssScoreMapping {
        low_max: 4.9,
        medium_max: 7.9,
        high_max: 9.4,
    };
    let custom_cvss_analyzer = CvssRiskAnalyzer::new(
        &effectiveness_calculator,
        &risk_matrix,
        Some(custom_mapping),
    );

    println!("\nAnalyzing Scenario 1 (High CVSS, No Controls) with Custom Mapping...");
    match custom_cvss_analyzer.analyze(&scenario1, &context) {
        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood,
            impact,
        }) => {
            println!("  Inherent Risk: {:?}", inherent_risk);
            println!("  Residual Risk: {:?}", residual_risk);
            println!("  Residual Likelihood: {:?}", likelihood);
            println!("  Residual Impact: {:?}", impact);
        }
        Ok(other) => println!("  Unexpected analysis result type: {:?}", other),
        Err(e) => println!("  Analysis failed: {}", e),
    }

    println!("\nAnalyzing Scenario 3 (Critical CVSS, High Control) with Custom Mapping...");
    match custom_cvss_analyzer.analyze(&scenario3, &context) {
        Ok(AnalysisResult::Qualitative {
            inherent_risk,
            residual_risk,
            likelihood,
            impact,
        }) => {
            println!("  Inherent Risk: {:?}", inherent_risk);
            println!("  Residual Risk: {:?}", residual_risk);
            println!("  Residual Likelihood: {:?}", likelihood);
            println!("  Residual Impact: {:?}", impact);
        }
        Ok(other) => println!("  Unexpected analysis result type: {:?}", other),
        Err(e) => println!("  Analysis failed: {}", e),
    }

    println!("\n--- CVSS Example Complete ---");
}
