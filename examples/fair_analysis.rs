// File: examples/fair_analysis.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use riskcalc::{
    AnalysisContext, AnalysisResult, Asset, AssetValue, Currency, FairAnalyzer, FairDistribution,
    FairFactors, FairSimulationConfig, Impact, Likelihood, LogNormalData, PertData, Result,
    RiskAnalyzer, RiskScenario, Threat, ThreatActorType, ThreatMotivation, UniformData,
    Vulnerability,
};

fn format_currency(value: f64, currency: Currency) -> String {
    format!("{} {:.2}", currency, value)
}

fn main() -> Result<()> {
    let asset = Asset {
        id: "ASSET003".to_string(),
        name: "Intellectual Property Server".to_string(),
        description: "Stores valuable design documents.".to_string(),
        value: AssetValue::QuantitativeOverall {
            value: 1_000_000.0,
            currency: Currency::EUR,
        },
        tags: Some(vec!["IP".to_string(), "Confidential".to_string()]),
    };
    let threat = Threat {
        id: "THREAT003".to_string(),
        name: "Corporate Espionage Agent".to_string(),
        description: "Insider or external agent attempting data theft.".to_string(),
        actor_type: Some(ThreatActorType::Other("Insider/External".to_string())),
        motivation: Some(ThreatMotivation::Other("Competitive Advantage".to_string())),
        capability: None,
        tags: Some(vec!["Espionage".to_string()]),
    };
    let vulnerability = Vulnerability {
        id: "VULN003".to_string(),
        name: "Weak Access Controls".to_string(),
        description: "Insufficient permission checks on sensitive folders.".to_string(),
        affected_assets: vec![asset.id.clone()],
        cvss: None,
        tags: Some(vec!["Access Control".to_string()]),
    };

    let fair_factors = FairFactors {
        threat_event_frequency: FairDistribution::Pert(PertData {
            min: 2.0,
            mode: 5.0,
            max: 15.0,
            lambda: 4.0,
        }),

        vulnerability: None,
        threat_capability: Some(FairDistribution::Uniform(UniformData {
            min: 0.4,
            max: 0.9,
        })),
        control_strength: Some(FairDistribution::Uniform(UniformData {
            min: 0.3,
            max: 0.7,
        })),

        primary_loss: FairDistribution::LogNormal(LogNormalData {
            mu: 8.0,
            sigma: 0.7,
        }),

        secondary_loss_event_frequency: FairDistribution::Pert(PertData {
            min: 0.05,
            mode: 0.1,
            max: 0.3,
            lambda: 4.0,
        }),

        secondary_loss_magnitude: FairDistribution::LogNormal(LogNormalData {
            mu: 11.0,
            sigma: 1.0,
        }),

        currency: Currency::EUR,
    };

    let scenario = RiskScenario {
        id: "RISK003-FAIR".to_string(),
        description: "Espionage agent steals IP due to weak access controls".to_string(),
        asset_id: asset.id.clone(),
        threat_id: threat.id.clone(),
        vulnerability_id: vulnerability.id.clone(),

        inherent_likelihood: Likelihood::FrameworkSpecific("FAIR".to_string(), 0.0),
        inherent_impact: Impact::FrameworkSpecific("FAIR".to_string(), 0.0, Currency::EUR),
        applied_controls: vec![],
        fair_factors: Some(fair_factors),
        tags: Some(vec!["Data Theft".to_string(), "IP Loss".to_string()]),
    };

    let sim_config = FairSimulationConfig {
        iterations: 20_000,
        lec_points: 20,
    };
    let analyzer = FairAnalyzer::new(sim_config);

    let context = AnalysisContext::default();

    let result = analyzer.analyze(&scenario, &context)?;

    println!("--- FAIR Analysis Example ---");
    println!("Risk Scenario: {}", scenario.description);

    match result {
        AnalysisResult::Fair(fair_result) => {
            println!(
                "FAIR Analysis Result ({} iterations):",
                fair_result.iterations
            );
            println!("Currency: {}", fair_result.currency);

            println!("\nSummary Statistics (Annualized Loss):");

            let mut sorted_stats: Vec<_> = fair_result.summary_statistics.iter().collect();

            sorted_stats.sort_by(|a, b| a.0.cmp(b.0));

            for (key, value) in sorted_stats {
                println!(
                    "  - {}: {}",
                    key,
                    format_currency(*value, fair_result.currency)
                );
            }

            println!("\nLoss Exceedance Curve (LEC) Points (Loss -> Probability of Exceeding):");

            for (loss, prob) in fair_result.loss_exceedance_curve.iter() {
                println!(
                    "  - {:>15} -> {:.1}%",
                    format_currency(*loss, fair_result.currency),
                    prob * 100.0
                );
            }

            println!("\nInterpretation:");
            println!(
                " - The 'Mean' represents the average expected annualized loss from this scenario."
            );
            if let Some(p90) = fair_result.summary_statistics.get("Percentile_90") {
                println!(
                    " - 'Percentile_90' ({}) indicates there's a 10% chance the annualized loss will exceed this amount.",
                    format_currency(*p90, fair_result.currency)
                );
            }
            println!(
                " - The LEC shows the probability of exceeding different loss thresholds within a year."
            );
        }
        _ => println!("Unexpected analysis result type: {:?}", result),
    }

    Ok(())
}
