use serde::Deserialize;
use std::fs;

#[derive(Debug, Deserialize, Clone)]
pub struct RulesConfig {
    pub thresholds: Thresholds,
    pub rate_limits: RateLimits,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Thresholds {
    pub block_score: u32,
    pub challenge_score: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RateLimits {
    pub window_seconds: u64,
    pub max_events_per_ip: usize,
    pub spike_score: u32,
}

impl RulesConfig {
    pub fn load(path: &str) -> Self {
        let content = fs::read_to_string(path).expect("failed to read rules.toml");
        toml::from_str(&content).expect("failed to parse rules.toml")
    }
}
