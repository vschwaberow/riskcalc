// File: src/fair.rs
// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025
// - Volker Schwaberow <volker@schwaberow.de>

use super::core::{AnalysisResult, Control, Currency, Impact, Likelihood, RiskScenario};
use super::error::{Result, RiskAnalysisError};
use super::traits::{AnalysisContext, ControlEffectivenessCalculator, RiskAnalyzer};
use rand::Rng;

use statrs::distribution::{Beta, LogNormal as StatrsLogNormal, Uniform};
use statrs::statistics::{Distribution as StatsDistribution, OrderStatistics};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Clone)]
pub enum FairDataError {
    #[error("Invalid distribution parameters for {dist_name}: {message}")]
    InvalidParameters { dist_name: String, message: String },
    #[error("Unsupported distribution type specified")]
    UnsupportedDistribution,
    #[error("Missing required FAIR factor: {factor_name}")]
    MissingFactor { factor_name: String },
    #[error("Calculation failed during simulation: {0}")]
    SimulationCalculationError(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct PertData {
    pub min: f64,
    pub mode: f64,
    pub max: f64,
    pub lambda: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogNormalData {
    pub mu: f64,
    pub sigma: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UniformData {
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConstantData {
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FairDistribution {
    Pert(PertData),
    LogNormal(LogNormalData),
    Uniform(UniformData),
    Constant(ConstantData),
}

impl FairDistribution {
    pub fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> std::result::Result<f64, FairDataError> {
        match self {
            FairDistribution::Pert(p) => {
                if !(p.min <= p.mode && p.mode <= p.max && p.min < p.max) {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "PERT".to_string(),
                        message: format!(
                            "Min <= Mode <= Max constraint violated (min={}, mode={}, max={})",
                            p.min, p.mode, p.max
                        ),
                    });
                }
                if p.lambda <= 0.0 {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "PERT".to_string(),
                        message: format!("Lambda must be positive (lambda={})", p.lambda),
                    });
                }

                let range = p.max - p.min;
                let alpha = 1.0 + p.lambda * (p.mode - p.min) / range;
                let beta = 1.0 + p.lambda * (p.max - p.mode) / range;

                let beta_dist =
                    Beta::new(alpha, beta).map_err(|e| FairDataError::InvalidParameters {
                        dist_name: "Beta (for PERT)".to_string(),
                        message: e.to_string(),
                    })?;

                let sampled_beta = rng.sample(beta_dist);
                Ok(p.min + sampled_beta * range)
            }
            FairDistribution::LogNormal(ln) => {
                if ln.sigma <= 0.0 {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "LogNormal".to_string(),
                        message: format!("Sigma must be positive (sigma={})", ln.sigma),
                    });
                }
                let dist = StatrsLogNormal::new(ln.mu, ln.sigma).map_err(|e| {
                    FairDataError::InvalidParameters {
                        dist_name: "LogNormal".to_string(),
                        message: e.to_string(),
                    }
                })?;
                Ok(rng.sample(dist))
            }
            FairDistribution::Uniform(u) => {
                if u.min >= u.max {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "Uniform".to_string(),
                        message: format!(
                            "Min must be less than Max (min={}, max={})",
                            u.min, u.max
                        ),
                    });
                }
                let dist =
                    Uniform::new(u.min, u.max).map_err(|e| FairDataError::InvalidParameters {
                        dist_name: "Uniform".to_string(),
                        message: e.to_string(),
                    })?;
                Ok(rng.sample(dist))
            }
            FairDistribution::Constant(c) => Ok(c.value),
        }
    }

    pub fn mean(&self) -> std::result::Result<f64, FairDataError> {
        match self {
            FairDistribution::Pert(p) => {
                if !(p.min <= p.mode && p.mode <= p.max && p.min < p.max) {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "PERT".to_string(),
                        message: "Min <= Mode <= Max constraint violated".to_string(),
                    });
                }
                if p.lambda <= 0.0 {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "PERT".to_string(),
                        message: "Lambda must be positive".to_string(),
                    });
                }

                Ok((p.min + p.lambda * p.mode + p.max) / (p.lambda + 2.0))
            }
            FairDistribution::LogNormal(ln) => {
                if ln.sigma <= 0.0 {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "LogNormal".to_string(),
                        message: "Sigma must be positive".to_string(),
                    });
                }
                let dist = StatrsLogNormal::new(ln.mu, ln.sigma).map_err(|e| {
                    FairDataError::InvalidParameters {
                        dist_name: "LogNormal".to_string(),
                        message: e.to_string(),
                    }
                })?;
                Ok(dist.mean().unwrap_or(f64::NAN))
            }
            FairDistribution::Uniform(u) => {
                if u.min >= u.max {
                    return Err(FairDataError::InvalidParameters {
                        dist_name: "Uniform".to_string(),
                        message: "Min must be less than Max".to_string(),
                    });
                }
                let dist =
                    Uniform::new(u.min, u.max).map_err(|e| FairDataError::InvalidParameters {
                        dist_name: "Uniform".to_string(),
                        message: e.to_string(),
                    })?;
                Ok(dist.mean().unwrap_or(f64::NAN))
            }
            FairDistribution::Constant(c) => Ok(c.value),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FairFactors {
    pub threat_event_frequency: FairDistribution,

    pub vulnerability: Option<FairDistribution>,

    pub threat_capability: Option<FairDistribution>,

    pub control_strength: Option<FairDistribution>,

    pub primary_loss: FairDistribution,

    pub secondary_loss_event_frequency: FairDistribution,

    pub secondary_loss_magnitude: FairDistribution,

    pub currency: Currency,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FairRiskResult {
    pub simulation_results: Vec<f64>,

    pub iterations: u32,

    pub currency: Currency,

    pub summary_statistics: HashMap<String, f64>,

    pub loss_exceedance_curve: Vec<(f64, f64)>,
}

#[derive(Default, Debug, Clone)]
pub struct FairControlEffectivenessCalculator {}

impl ControlEffectivenessCalculator for FairControlEffectivenessCalculator {
    fn calculate_residual_likelihood(
        &self,
        inherent_likelihood: &Likelihood,
        _controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Likelihood> {
        match inherent_likelihood {
            Likelihood::FrameworkSpecific(fw, _) if fw == "FAIR" => Ok(inherent_likelihood.clone()),
            _ => Err(RiskAnalysisError::UnsupportedAnalysisType),
        }
    }

    fn calculate_residual_impact(
        &self,
        inherent_impact: &Impact,
        _controls: &[&Control],
        _context: &AnalysisContext,
    ) -> Result<Impact> {
        match inherent_impact {
            Impact::FrameworkSpecific(fw, _, _) if fw == "FAIR" => Ok(inherent_impact.clone()),
            _ => Err(RiskAnalysisError::UnsupportedAnalysisType),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FairSimulationConfig {
    pub iterations: u32,
    pub lec_points: usize,
}

impl Default for FairSimulationConfig {
    fn default() -> Self {
        FairSimulationConfig {
            iterations: 10_000,
            lec_points: 20,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FairRiskCalculator {
    config: FairSimulationConfig,
}

impl FairRiskCalculator {
    pub fn new(config: FairSimulationConfig) -> Self {
        Self { config }
    }

    fn run_simulation_iteration<R: Rng + ?Sized>(
        &self,
        factors: &FairFactors,
        rng: &mut R,
    ) -> std::result::Result<f64, FairDataError> {
        let vuln_probability = match (&factors.vulnerability, &factors.threat_capability, &factors.control_strength) {
                (Some(dist), _, _) => dist.sample(rng)?,
                (None, Some(tcap_dist), Some(cs_dist)) => {
                    let tcap_sample = tcap_dist.sample(rng)?;
                    let cs_sample = cs_dist.sample(rng)?;
                    if tcap_sample > cs_sample { 1.0 } else { 0.0 }
                }

                _ => return Err(FairDataError::MissingFactor{ factor_name: "Cannot determine Vulnerability: requires either 'vulnerability' distribution or both 'threat_capability' and 'control_strength' distributions.".to_string() }),
            };

        let vuln_probability = vuln_probability.clamp(0.0, 1.0);

        let tef_sample = factors.threat_event_frequency.sample(rng)?;

        let tef_sample = tef_sample.max(0.0);
        let lef = tef_sample * vuln_probability;

        let primary_loss_sample = factors.primary_loss.sample(rng)?.max(0.0);

        let secondary_event_prob = factors
            .secondary_loss_event_frequency
            .sample(rng)?
            .clamp(0.0, 1.0);
        let secondary_loss_sample = if rng.r#gen::<f64>() < secondary_event_prob {
            factors.secondary_loss_magnitude.sample(rng)?.max(0.0)
        } else {
            0.0
        };

        let lm = primary_loss_sample + secondary_loss_sample;

        let risk = lef * lm;

        Ok(risk)
    }

    fn analyze_simulation_results(
        &self,
        mut results: Vec<f64>,
        currency: Currency,
    ) -> FairRiskResult {
        let iterations = results.len() as u32;
        if iterations == 0 {
            return FairRiskResult {
                simulation_results: vec![],
                iterations: 0,
                currency,
                summary_statistics: HashMap::new(),
                loss_exceedance_curve: vec![],
            };
        }

        results.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let mut summary_stats = HashMap::new();
        let sum: f64 = results.iter().sum();
        let mean = sum / iterations as f64;
        summary_stats.insert("Mean".to_string(), mean);
        summary_stats.insert("Min".to_string(), *results.first().unwrap_or(&0.0));
        summary_stats.insert("Max".to_string(), *results.last().unwrap_or(&0.0));

        if iterations > 1 {
            let variance =
                results.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (iterations - 1) as f64;
            summary_stats.insert("StdDev".to_string(), variance.sqrt());
        } else {
            summary_stats.insert("StdDev".to_string(), 0.0);
        }

        let percentiles_to_calc = [0.05, 0.10, 0.25, 0.50, 0.75, 0.90, 0.95];

        let mut data = statrs::statistics::Data::new(results.clone());

        for &p in &percentiles_to_calc {
            let percentile_value = data.quantile(p);
            summary_stats.insert(format!("Percentile_{:.0}", p * 100.0), percentile_value);
        }
        summary_stats.insert(
            "Median".to_string(),
            *summary_stats.get("Percentile_50").unwrap_or(&f64::NAN),
        );

        let mut lec = Vec::with_capacity(self.config.lec_points + 2);

        lec.push((*results.first().unwrap_or(&0.0), 1.0));

        let iterations_f64 = iterations as f64;
        for i in 1..self.config.lec_points {
            let p_exc = 1.0 - (i as f64 / self.config.lec_points as f64);

            let idx = ((1.0 - p_exc) * (iterations_f64 - 1.0)).round() as usize;

            let loss_value = results[idx.min(results.len() - 1)];

            lec.push((loss_value, p_exc));
        }

        let max_loss = *results.last().unwrap_or(&0.0);
        if lec
            .last()
            .map_or(true, |(last_loss, _)| *last_loss != max_loss)
        {
            lec.push((max_loss, 0.0));
        }

        FairRiskResult {
            simulation_results: results,
            iterations,
            currency,
            summary_statistics: summary_stats,
            loss_exceedance_curve: lec,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FairAnalyzer {
    risk_calculator: FairRiskCalculator,
}

impl FairAnalyzer {
    pub fn new(config: FairSimulationConfig) -> Self {
        Self {
            risk_calculator: FairRiskCalculator::new(config),
        }
    }
}

impl RiskAnalyzer for FairAnalyzer {
    fn analyze(
        &self,
        scenario: &RiskScenario,
        _context: &AnalysisContext,
    ) -> Result<AnalysisResult> {
        let factors = scenario.fair_factors.as_ref().ok_or_else(|| {
            RiskAnalysisError::MissingData(
                "RiskScenario is missing FairFactors required for FAIR analysis.".to_string(),
            )
        })?;

        let currency = factors.currency;

        if let Impact::FrameworkSpecific(fw, _, impact_curr) = &scenario.inherent_impact {
            if fw == "FAIR" && *impact_curr != currency {
                eprintln!(
                    "Warning: Currency mismatch between FairFactors ({}) and Impact::FrameworkSpecific(\"FAIR\", _, {})). Using currency from FairFactors.",
                    currency, impact_curr
                );
            }
        }

        let mut rng = rand::thread_rng();
        let mut results = Vec::with_capacity(self.risk_calculator.config.iterations as usize);
        for _ in 0..self.risk_calculator.config.iterations {
            match self
                .risk_calculator
                .run_simulation_iteration(factors, &mut rng)
            {
                Ok(risk_value) => results.push(risk_value),
                Err(e) => return Err(RiskAnalysisError::FairDataError(e)),
            }
        }

        let fair_result = self
            .risk_calculator
            .analyze_simulation_results(results, currency);

        Ok(AnalysisResult::Fair(fair_result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::*;
    use crate::traits::AnalysisContext;
    use approx::assert_relative_eq;

    fn create_test_fair_factors() -> FairFactors {
        FairFactors {
            threat_event_frequency: FairDistribution::Pert(PertData {
                min: 1.0,
                mode: 5.0,
                max: 10.0,
                lambda: 4.0,
            }),
            vulnerability: None,

            threat_capability: Some(FairDistribution::Uniform(UniformData {
                min: 0.1,
                max: 0.9,
            })),
            control_strength: Some(FairDistribution::Uniform(UniformData {
                min: 0.3,
                max: 0.7,
            })),

            primary_loss: FairDistribution::LogNormal(LogNormalData {
                mu: 9.0,
                sigma: 0.5,
            }),
            secondary_loss_event_frequency: FairDistribution::Pert(PertData {
                min: 0.1,
                mode: 0.2,
                max: 0.5,
                lambda: 4.0,
            }),
            secondary_loss_magnitude: FairDistribution::LogNormal(LogNormalData {
                mu: 10.0,
                sigma: 1.0,
            }),
            currency: Currency::USD,
        }
    }

    #[test]
    fn test_distribution_sampling() {
        let mut rng = rand::thread_rng();
        let pert = FairDistribution::Pert(PertData {
            min: 10.0,
            mode: 20.0,
            max: 50.0,
            lambda: 4.0,
        });
        let ln = FairDistribution::LogNormal(LogNormalData {
            mu: 9.0,
            sigma: 0.5,
        });
        let uniform = FairDistribution::Uniform(UniformData {
            min: 100.0,
            max: 200.0,
        });
        let constant = FairDistribution::Constant(ConstantData { value: 42.0 });

        let pert_sample = pert.sample(&mut rng).unwrap();
        assert!(pert_sample >= 10.0 && pert_sample <= 50.0);

        let ln_sample = ln.sample(&mut rng).unwrap();
        assert!(ln_sample > 0.0);

        let uniform_sample = uniform.sample(&mut rng).unwrap();
        assert!(uniform_sample >= 100.0 && uniform_sample < 200.0);

        let constant_sample = constant.sample(&mut rng).unwrap();
        assert_eq!(constant_sample, 42.0);
    }

    #[test]
    fn test_distribution_mean() {
        let pert = FairDistribution::Pert(PertData {
            min: 10.0,
            mode: 20.0,
            max: 50.0,
            lambda: 4.0,
        });
        let ln = FairDistribution::LogNormal(LogNormalData {
            mu: 9.0,
            sigma: 0.5,
        });
        let uniform = FairDistribution::Uniform(UniformData {
            min: 100.0,
            max: 200.0,
        });
        let constant = FairDistribution::Constant(ConstantData { value: 42.0 });

        let expected_pert_mean = (10.0 + 4.0 * 20.0 + 50.0) / (4.0 + 2.0);
        assert_relative_eq!(pert.mean().unwrap(), expected_pert_mean, epsilon = 1e-6);

        let expected_ln_mean = (9.0 + 0.5_f64.powi(2) / 2.0).exp();
        assert_relative_eq!(ln.mean().unwrap(), expected_ln_mean, epsilon = 1.0);

        let expected_uniform_mean = (100.0 + 200.0) / 2.0;
        assert_relative_eq!(
            uniform.mean().unwrap(),
            expected_uniform_mean,
            epsilon = 1e-6
        );

        assert_eq!(constant.mean().unwrap(), 42.0);
    }

    #[test]
    fn test_fair_simulation_iteration() {
        let calculator = FairRiskCalculator::new(FairSimulationConfig::default());
        let factors = create_test_fair_factors();
        let mut rng = rand::thread_rng();

        let result = calculator.run_simulation_iteration(&factors, &mut rng);
        assert!(result.is_ok());
        let risk_value = result.unwrap();
        assert!(risk_value >= 0.0);
    }

    #[test]
    fn test_fair_analyzer_end_to_end() {
        let config = FairSimulationConfig {
            iterations: 1000,
            lec_points: 10,
        };
        let lec_points = config.lec_points;
        let analyzer = FairAnalyzer::new(config);
        let factors = create_test_fair_factors();

        let scenario = RiskScenario {
            id: "R-FAIR-E2E".to_string(),
            description: "FAIR End-to-End Test".to_string(),
            asset_id: "A001".to_string(),
            threat_id: "T001".to_string(),
            vulnerability_id: "V001".to_string(),

            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::High),

            inherent_impact: Impact::FrameworkSpecific("FAIR".to_string(), 0.0, Currency::USD),
            applied_controls: vec![],
            fair_factors: Some(factors),
            tags: None,
        };

        let context = AnalysisContext::default();

        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_ok());
        let analysis_result = result.unwrap();
        match analysis_result {
            AnalysisResult::Fair(fair_res) => {
                assert_eq!(fair_res.iterations, 1000);
                assert_eq!(fair_res.currency, Currency::USD);
                assert_eq!(fair_res.simulation_results.len(), 1000);

                assert!(fair_res.summary_statistics.contains_key("Mean"));
                assert!(fair_res.summary_statistics.contains_key("Median"));
                assert!(fair_res.summary_statistics.contains_key("Min"));
                assert!(fair_res.summary_statistics.contains_key("Max"));
                assert!(fair_res.summary_statistics.contains_key("Percentile_90"));

                assert_eq!(fair_res.loss_exceedance_curve.len(), lec_points + 1);

                assert_relative_eq!(
                    fair_res.loss_exceedance_curve.first().unwrap().1,
                    1.0,
                    epsilon = 1e-9
                );
                assert_relative_eq!(
                    fair_res.loss_exceedance_curve.last().unwrap().1,
                    0.0,
                    epsilon = 1e-9
                );

                let calculated_mean = fair_res.summary_statistics["Mean"];
                println!("Calculated Mean ALE: {:.2}", calculated_mean);

                assert!(calculated_mean > 10_000.0 && calculated_mean < 100_000.0);
            }
            _ => panic!("Expected AnalysisResult::Fair"),
        }
    }

    #[test]
    fn test_fair_analyzer_missing_factors() {
        let config = FairSimulationConfig::default();
        let analyzer = FairAnalyzer::new(config);
        let scenario = RiskScenario {
            id: "R-FAIR-MISS".to_string(),
            description: "FAIR Missing Factors".to_string(),
            asset_id: "A001".to_string(),
            threat_id: "T001".to_string(),
            vulnerability_id: "V001".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::High),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::High),
            applied_controls: vec![],
            fair_factors: None,
            tags: None,
        };
        let context = AnalysisContext::default();
        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_err());
        match result.unwrap_err() {
            RiskAnalysisError::MissingData(msg) => {
                assert!(msg.contains("missing FairFactors"));
            }
            e => panic!("Expected MissingData error, got {:?}", e),
        }
    }

    #[test]
    fn test_fair_analyzer_missing_vuln_factors() {
        let config = FairSimulationConfig::default();
        let analyzer = FairAnalyzer::new(config);
        let mut factors = create_test_fair_factors();
        factors.vulnerability = None;
        factors.threat_capability = None;

        let scenario = RiskScenario {
            id: "R-FAIR-VULN".to_string(),
            description: "FAIR Missing Vuln Factors".to_string(),
            asset_id: "A001".to_string(),
            threat_id: "T001".to_string(),
            vulnerability_id: "V001".to_string(),
            inherent_likelihood: Likelihood::Qualitative(QualitativeLevel::High),
            inherent_impact: Impact::QualitativeOverall(QualitativeLevel::High),
            applied_controls: vec![],
            fair_factors: Some(factors),
            tags: None,
        };
        let context = AnalysisContext::default();
        let result = analyzer.analyze(&scenario, &context);

        assert!(result.is_err());
        match result.unwrap_err() {
            RiskAnalysisError::FairDataError(FairDataError::MissingFactor { factor_name: msg }) => {
                assert!(msg.contains("Cannot determine Vulnerability"));
            }
            e => panic!(
                "Expected MissingFactor error for Vulnerability, got {:?}",
                e
            ),
        }
    }
}
