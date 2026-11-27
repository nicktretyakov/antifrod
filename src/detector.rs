use dashmap::DashMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceTelemetry {
    pub user_agent: String,
    pub platform: String,
    pub screen_resolution: String,
    pub timezone: String,
    pub max_touch_points: u8,
    pub webdriver: bool,
    pub webgl_renderer: Option<String>,
}

#[derive(Debug, Clone)]
struct ActionPoint {
    action: String,
    timestamp_ms: u64,
}

pub struct RealtimeDetector {
    ip_windows: DashMap<IpAddr, VecDeque<Instant>>,
    sessions: DashMap<String, VecDeque<ActionPoint>>,
}

impl RealtimeDetector {
    pub fn new() -> Self {
        Self {
            ip_windows: DashMap::new(),
            sessions: DashMap::new(),
        }
    }

    pub fn build_fingerprint(dev: &DeviceTelemetry) -> String {
        let raw = format!(
            "{}|{}|{}|{}",
            dev.user_agent.trim().to_lowercase(),
            dev.platform.trim().to_lowercase(),
            dev.screen_resolution.trim(),
            dev.timezone.trim()
        );
        let mut hasher = Sha256::new();
        hasher.update(raw.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn record_ip_rate(&self, ip: IpAddr, window: Duration) -> usize {
        let now = Instant::now();
        let mut q = self.ip_windows.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
        q.len()
    }

    /// Поведенческий анализ: возвращает (дополнительный_скор, средний_интервал_мс)
    pub fn analyze_behavior(&self, fp: &str, action: &str, timestamp_ms: u64) -> (u32, f64, Vec<&'static str>) {
        let mut history = self.sessions.entry(fp.to_string()).or_default();
        let mut risk = 0;
        let mut flags = Vec::new();
        let mut avg_delta = 2000.0;

        if let Some(prev) = history.back() {
            let delta = timestamp_ms.saturating_sub(prev.timestamp_ms);
            avg_delta = delta as f64;

            if prev.action == "page_view" && action == "checkout" && delta < 500 {
                risk += 55;
                flags.push("fast_checkout_bot");
            }
        } else if action == "checkout" {
            risk += 45;
            flags.push("direct_checkout_without_view");
        }

        if history.len() >= 20 {
            history.pop_front();
        }
        history.push_back(ActionPoint {
            action: action.to_string(),
            timestamp_ms,
        });

        (risk, avg_delta, flags)
    }

    /// Проверка эмуляторов и подмены окружения
    pub fn analyze_device(dev: &DeviceTelemetry) -> (u32, Vec<&'static str>) {
        let mut risk = 0;
        let mut flags = Vec::new();

        if dev.webdriver {
            risk += 85;
            flags.push("webdriver_detected");
        }

        if let Some(renderer) = &dev.webgl_renderer {
            let r = renderer.to_lowercase();
            if r.contains("swiftshader") || r.contains("llvmpipe") || r.contains("goldfish") {
                risk += 70;
                flags.push("virtual_gpu_renderer");
            }
        }

        let ua = dev.user_agent.to_lowercase();
        if (ua.contains("iphone") || ua.contains("ipad")) && dev.max_touch_points == 0 {
            risk += 65;
            flags.push("ios_spoof_no_touch");
        }

        (risk, flags)
    }

    pub fn cleanup(&self, window: Duration) {
        let now = Instant::now();
        self.ip_windows.retain(|_, q| {
            while let Some(&front) = q.front() {
                if now.duration_since(front) > window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }
}
