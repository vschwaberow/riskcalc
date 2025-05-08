// File: src/core.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Currency {
    USD,
    EUR,
    GBP,
    JPY,
    Other(u16),
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Currency::USD => write!(f, "USD"),
            Currency::EUR => write!(f, "EUR"),
            Currency::GBP => write!(f, "GBP"),
            Currency::JPY => write!(f, "JPY"),
            Currency::Other(code) => write!(f, "CUR({})", code),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum QualitativeLevel {
    VeryLow,
    Low,
    Medium,
    High,
    VeryHigh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CiaLevel {
    None,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiaValue {
    pub confidentiality: CiaLevel,
    pub integrity: CiaLevel,
    pub availability: CiaLevel,
}

impl Default for CiaValue {
    fn default() -> Self {
        CiaValue {
            confidentiality: CiaLevel::None,
            integrity: CiaLevel::None,
            availability: CiaLevel::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AssetValue {
    QualitativeOverall(QualitativeLevel),

    QualitativeCia(CiaValue),

    QuantitativeOverall { value: f64, currency: Currency },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Asset {
    pub id: String,
    pub name: String,
    pub description: String,

    pub value: AssetValue,

    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ThreatActorType {
    Insider,
    External,
    Accidental,
    Natural,
    Partner,
    Unknown,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ThreatMotivation {
    Financial,
    Espionage,
    Hacktivism,
    Revenge,
    Notoriety,
    Accidental,
    Coercion,
    Unknown,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Threat {
    pub id: String,
    pub name: String,
    pub description: String,

    pub actor_type: Option<ThreatActorType>,

    pub motivation: Option<ThreatMotivation>,

    pub capability: Option<QualitativeLevel>,

    pub tags: Option<Vec<String>>,
}

pub trait CvssProvider: Send + Sync {
    fn get_cvss_score(&self) -> Option<f64>;
    fn get_cvss_vector(&self) -> Option<String>;

    fn clone_box(&self) -> Box<dyn CvssProvider>;
}

impl Clone for Box<dyn CvssProvider> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

impl fmt::Debug for Box<dyn CvssProvider> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CvssProvider")
            .field("score", &self.get_cvss_score())
            .field("vector", &self.get_cvss_vector())
            .finish()
    }
}

impl PartialEq for Box<dyn CvssProvider> {
    fn eq(&self, other: &Self) -> bool {
        self.get_cvss_score() == other.get_cvss_score()
            && self.get_cvss_vector() == other.get_cvss_vector()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Vulnerability {
    pub id: String,
    pub name: String,
    pub description: String,

    pub affected_assets: Vec<String>,

    pub cvss: Option<Box<dyn CvssProvider>>,

    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CvssV3_1 {
    pub score: f64,
    pub vector: String,
}

impl CvssProvider for CvssV3_1 {
    fn get_cvss_score(&self) -> Option<f64> {
        Some(self.score)
    }
    fn get_cvss_vector(&self) -> Option<String> {
        Some(self.vector.clone())
    }

    fn clone_box(&self) -> Box<dyn CvssProvider> {
        Box::new(self.clone())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ControlEffectiveness {
    QualitativeOverall(QualitativeLevel),

    QuantitativeOverall(f64),

    Detailed {
        likelihood_reduction: Option<ControlEffectivenessValue>,

        impact_reduction: Option<ControlEffectivenessValue>,

        effective_against_threats: Option<Vec<String>>,

        effective_against_vulnerabilities: Option<Vec<String>>,
    },

    FrameworkSpecific(String, HashMap<String, String>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ControlEffectivenessValue {
    Qualitative(QualitativeLevel),
    Quantitative(f64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Control {
    pub id: String,
    pub name: String,
    pub description: String,

    pub effectiveness: ControlEffectiveness,

    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Likelihood {
    Qualitative(QualitativeLevel),

    Quantitative {
        value: f64,
        unit: LikelihoodUnit,

        confidence: Option<f64>,
    },

    FrameworkSpecific(String, f64),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LikelihoodUnit {
    EventsPerYear,
    Probability,
    EventsPerHour,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Impact {
    QualitativeOverall(QualitativeLevel),

    QualitativeCia(CiaValue),

    QuantitativeOverall {
        value: f64,
        currency: Currency,

        confidence: Option<f64>,
    },

    FrameworkSpecific(String, f64, Currency),
}

#[derive(Debug, Clone)]
pub struct RiskScenario {
    pub id: String,
    pub description: String,
    pub asset_id: String,
    pub threat_id: String,
    pub vulnerability_id: String,

    pub inherent_likelihood: Likelihood,

    pub inherent_impact: Impact,

    pub applied_controls: Vec<String>,

    pub tags: Option<Vec<String>>,

    pub fair_factors: Option<super::fair::FairFactors>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AnalysisResult {
    Qualitative {
        inherent_risk: QualitativeLevel,
        residual_risk: QualitativeLevel,
        likelihood: QualitativeLevel,
        impact: QualitativeLevel,
    },

    Quantitative {
        inherent_risk_value: f64,
        residual_risk_value: f64,
        currency: Currency,
        residual_likelihood: f64,
        residual_impact: f64,
        likelihood_unit: LikelihoodUnit,
    },

    Fair(super::fair::FairRiskResult),

    NotAnalyzed(String),

    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_currency_display() {
        assert_eq!(format!("{}", Currency::USD), "USD");
        assert_eq!(format!("{}", Currency::EUR), "EUR");
        assert_eq!(format!("{}", Currency::GBP), "GBP");
        assert_eq!(format!("{}", Currency::JPY), "JPY");
        assert_eq!(format!("{}", Currency::Other(978)), "CUR(978)");
    }

    #[test]
    fn test_cia_value_default() {
        let default_cia = CiaValue::default();
        assert_eq!(default_cia.confidentiality, CiaLevel::None);
        assert_eq!(default_cia.integrity, CiaLevel::None);
        assert_eq!(default_cia.availability, CiaLevel::None);
    }

    #[test]
    fn test_cvss_v3_1_provider() {
        let cvss_info = CvssV3_1 {
            score: 7.8,
            vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H".to_string(),
        };

        assert_eq!(cvss_info.get_cvss_score(), Some(7.8));
        assert_eq!(
            cvss_info.get_cvss_vector(),
            Some("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H".to_string())
        );
    }

    #[test]
    fn test_boxed_cvss_provider() {
        let cvss1: Box<dyn CvssProvider> = Box::new(CvssV3_1 {
            score: 7.8,
            vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H".to_string(),
        });

        let cvss2: Box<dyn CvssProvider> = Box::new(CvssV3_1 {
            score: 7.8,
            vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H".to_string(),
        });

        let cvss3: Box<dyn CvssProvider> = Box::new(CvssV3_1 {
            score: 5.3,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N".to_string(),
        });

        let cvss1_clone = cvss1.clone();

        assert_eq!(cvss1.get_cvss_score(), cvss1_clone.get_cvss_score());
        assert_eq!(cvss1.get_cvss_vector(), cvss1_clone.get_cvss_vector());

        assert!(cvss1 == cvss1_clone.clone());

        assert_eq!(cvss1.get_cvss_score(), cvss2.get_cvss_score());
        assert_eq!(cvss1.get_cvss_vector(), cvss2.get_cvss_vector());
        assert_ne!(cvss1.get_cvss_score(), cvss3.get_cvss_score());

        assert_ne!(cvss1.get_cvss_vector(), cvss3.get_cvss_vector());

        assert!(cvss1.clone() == cvss2.clone());
        assert!(cvss1.clone() != cvss3.clone());

        let debug_str = format!("{:?}", cvss1);
        assert!(debug_str.contains("CvssProvider"));
        assert!(debug_str.contains("score: Some(7.8)"));
        assert!(
            debug_str.contains("vector: Some(\"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H\")")
        );

        let vuln1 = Vulnerability {
            id: "V-001".to_string(),
            name: "Vuln 1".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: Some(cvss1.clone()),
            tags: None,
        };
        let vuln2 = Vulnerability {
            id: "V-002".to_string(),
            name: "Vuln 2".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: Some(cvss1_clone.clone()),
            tags: None,
        };
        let vuln3 = Vulnerability {
            id: "V-003".to_string(),
            name: "Vuln 3".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: Some(cvss3.clone()),
            tags: None,
        };
        let vuln4 = Vulnerability {
            id: "V-004".to_string(),
            name: "Vuln 4".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: None,
            tags: None,
        };
        let vuln5 = Vulnerability {
            id: "V-005".to_string(),
            name: "Vuln 5".to_string(),
            description: "".to_string(),
            affected_assets: vec![],
            cvss: None,
            tags: None,
        };

        match (&vuln1.cvss, &vuln2.cvss) {
            (Some(a), Some(b)) => {
                assert_eq!(a.get_cvss_score(), b.get_cvss_score());
                assert_eq!(a.get_cvss_vector(), b.get_cvss_vector());
            }
            (None, None) => {}
            _ => panic!("vuln1.cvss should be equal to vuln2.cvss"),
        }

        match (&vuln1.cvss, &vuln3.cvss) {
            (Some(a), Some(b)) => {
                assert!(
                    a.get_cvss_score() != b.get_cvss_score()
                        || a.get_cvss_vector() != b.get_cvss_vector()
                );
            }
            (None, None) => panic!("vuln1.cvss should not be equal to vuln3.cvss (None vs None)"),
            _ => {}
        }

        match (&vuln1.cvss, &vuln4.cvss) {
            (Some(_), None) => {}
            _ => panic!("vuln1.cvss should not be equal to vuln4.cvss (Some vs None expected)"),
        }

        match (&vuln4.cvss, &vuln5.cvss) {
            (None, None) => {}
            _ => panic!("vuln4.cvss should be equal to vuln5.cvss (None vs None expected)"),
        }
    }
}
