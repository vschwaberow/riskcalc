// File: examples/grouping_analysis.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use riskcalc::core::*;
use std::collections::HashMap;

fn main() {
    println!("--- Grouping Example ---");

    let assets = vec![
        Asset {
            id: "ASSET-001".to_string(),
            name: "Customer Database Server".to_string(),
            description: "Stores sensitive customer PII".to_string(),
            value: AssetValue::QualitativeOverall(QualitativeLevel::VeryHigh),
            tags: Some(vec![
                "database".to_string(),
                "pii".to_string(),
                "production".to_string(),
            ]),
        },
        Asset {
            id: "ASSET-002".to_string(),
            name: "Finance Workstation".to_string(),
            description: "Used for financial reporting".to_string(),
            value: AssetValue::QuantitativeOverall {
                value: 5000.0,
                currency: Currency::EUR,
            },
            tags: Some(vec!["workstation".to_string(), "finance".to_string()]),
        },
        Asset {
            id: "ASSET-003".to_string(),
            name: "Marketing Website".to_string(),
            description: "Public facing website".to_string(),
            value: AssetValue::QualitativeOverall(QualitativeLevel::Medium),
            tags: Some(vec![
                "web".to_string(),
                "public".to_string(),
                "production".to_string(),
            ]),
        },
        Asset {
            id: "ASSET-004".to_string(),
            name: "Internal File Server".to_string(),
            description: "General purpose file storage".to_string(),
            value: AssetValue::QualitativeOverall(QualitativeLevel::Low),
            tags: Some(vec!["storage".to_string(), "internal".to_string()]),
        },
    ];

    let threats = vec![
        Threat {
            id: "TH-001".to_string(),
            name: "Phishing Campaign".to_string(),
            description: "Targeted phishing emails".to_string(),
            actor_type: Some(ThreatActorType::External),
            motivation: Some(ThreatMotivation::Financial),
            capability: Some(QualitativeLevel::Medium),
            tags: Some(vec![
                "social_engineering".to_string(),
                "external".to_string(),
            ]),
        },
        Threat {
            id: "TH-002".to_string(),
            name: "Ransomware Attack".to_string(),
            description: "Malware encrypting files".to_string(),
            actor_type: Some(ThreatActorType::External),
            motivation: Some(ThreatMotivation::Financial),
            capability: Some(QualitativeLevel::High),
            tags: Some(vec!["malware".to_string(), "external".to_string()]),
        },
        Threat {
            id: "TH-003".to_string(),
            name: "Accidental Data Deletion".to_string(),
            description: "User error leading to data loss".to_string(),
            actor_type: Some(ThreatActorType::Accidental),
            motivation: Some(ThreatMotivation::Accidental),
            capability: None,
            tags: Some(vec!["insider".to_string(), "accidental".to_string()]),
        },
    ];

    let _vulnerabilities = vec![
        Vulnerability {
            id: "VULN-001".to_string(),
            name: "Unpatched OS".to_string(),
            description: "Server OS missing critical security patches".to_string(),
            affected_assets: vec!["ASSET-001".to_string()],
            cvss: None,
            tags: Some(vec!["patch_management".to_string(), "os".to_string()]),
        },
        Vulnerability {
            id: "VULN-002".to_string(),
            name: "Weak User Passwords".to_string(),
            description: "Users employ easily guessable passwords".to_string(),
            affected_assets: vec!["ASSET-002".to_string()],
            cvss: None,
            tags: Some(vec![
                "authentication".to_string(),
                "user_behavior".to_string(),
            ]),
        },
    ];

    let controls = vec![
        Control {
            id: "CTRL-001".to_string(),
            name: "Security Awareness Training".to_string(),
            description: "Regular training for employees on security threats".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::Medium),
            tags: Some(vec![
                "training".to_string(),
                "preventive".to_string(),
                "user_behavior".to_string(),
            ]),
        },
        Control {
            id: "CTRL-002".to_string(),
            name: "Endpoint Detection and Response (EDR)".to_string(),
            description: "Monitors endpoints for malicious activity".to_string(),
            effectiveness: ControlEffectiveness::QuantitativeOverall(0.75),
            tags: Some(vec![
                "technical".to_string(),
                "detective".to_string(),
                "malware".to_string(),
            ]),
        },
        Control {
            id: "CTRL-003".to_string(),
            name: "Regular Patching".to_string(),
            description: "Process for timely application of security patches".to_string(),
            effectiveness: ControlEffectiveness::QualitativeOverall(QualitativeLevel::High),
            tags: Some(vec![
                "technical".to_string(),
                "preventive".to_string(),
                "patch_management".to_string(),
            ]),
        },
    ];

    let scenarios = vec![
        RiskScenario {
            id: "RS-001".to_string(),
            description: "Phishing attack compromises Finance Workstation".to_string(),
            asset_id: "ASSET-002".to_string(),
            threat_id: "TH-001".to_string(),
            vulnerability_id: "VULN-002".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Medium),
            inherent_impact: Impact::QuantitativeOverall {
                value: 5000.0,
                currency: Currency::EUR,
                confidence: None,
            },
            applied_controls: vec!["CTRL-001".to_string()],
            tags: Some(vec!["finance".to_string(), "phishing".to_string()]),
            fair_factors: None,
        },
        RiskScenario {
            id: "RS-002".to_string(),
            description: "Ransomware encrypts Customer Database via unpatched OS".to_string(),
            asset_id: "ASSET-001".to_string(),
            threat_id: "TH-002".to_string(),
            vulnerability_id: "VULN-001".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::Low),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::VeryHigh),
            applied_controls: vec!["CTRL-002".to_string(), "CTRL-003".to_string()],
            tags: Some(vec![
                "database".to_string(),
                "ransomware".to_string(),
                "pii".to_string(),
            ]),
            fair_factors: None,
        },
    ];

    println!("\n--- Filtering Examples ---");

    println!("\nAssets tagged 'production':");
    let production_assets: Vec<&Asset> = assets
        .iter()
        .filter(|asset| {
            asset
                .tags
                .as_ref()
                .map_or(false, |tags| tags.contains(&"production".to_string()))
        })
        .collect();
    for asset in production_assets {
        println!(" - {} ({})", asset.name, asset.id);
    }

    println!("\nThreats tagged 'external':");
    let external_threats: Vec<&Threat> = threats
        .iter()
        .filter(|threat| {
            threat
                .tags
                .as_ref()
                .map_or(false, |tags| tags.contains(&"external".to_string()))
        })
        .collect();
    for threat in external_threats {
        println!(" - {} ({})", threat.name, threat.id);
    }

    println!("\nControls tagged 'user_behavior':");
    let user_behavior_controls: Vec<&Control> = controls
        .iter()
        .filter(|control| {
            control
                .tags
                .as_ref()
                .map_or(false, |tags| tags.contains(&"user_behavior".to_string()))
        })
        .collect();
    for control in user_behavior_controls {
        println!(" - {} ({})", control.name, control.id);
    }

    println!("\nRisk Scenarios tagged 'finance':");
    let finance_scenarios: Vec<&RiskScenario> = scenarios
        .iter()
        .filter(|scenario| {
            scenario
                .tags
                .as_ref()
                .map_or(false, |tags| tags.contains(&"finance".to_string()))
        })
        .collect();
    for scenario in finance_scenarios {
        println!(" - {} ({})", scenario.description, scenario.id);
    }

    println!("\n--- Grouping Example (Count by Asset Tag) ---");
    let mut asset_tag_counts: HashMap<String, usize> = HashMap::new();
    for asset in &assets {
        if let Some(tags) = &asset.tags {
            for tag in tags {
                *asset_tag_counts.entry(tag.clone()).or_insert(0) += 1;
            }
        }
    }

    println!("Asset counts per tag:");
    for (tag, count) in asset_tag_counts {
        println!(" - {}: {}", tag, count);
    }

    println!("\n--- End of Grouping Example ---");
}
