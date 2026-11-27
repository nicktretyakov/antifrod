mod config;
mod detector;
mod ml;
mod security;

use arc_swap::ArcSwap;
use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use config::RulesConfig;
use detector::{DeviceTelemetry, RealtimeDetector};
use ml::{predict_anomaly, train_initial_model, RfModel};
use prometheus::{Encoder, IntCounterVec, Opts, Registry, TextEncoder};
use security::ReplayGuard;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time;
use tracing::{info, warn};

const HMAC_SECRET: &[u8] = b"super_secret_key_change_in_prod";

#[derive(Clone)]
struct AppState {
    cfg: Arc<RulesConfig>,
    guard: Arc<ReplayGuard>,
    detector: Arc<RealtimeDetector>,
    model: Arc<ArcSwap<RfModel>>,
    registry: Registry,
    events_counter: IntCounterVec,
}

#[derive(Debug, Deserialize)]
struct IncomingEvent {
    event_id: String,
    timestamp_secs: u64,
    signature_hex: String,
    ip: IpAddr,
    action: String,
    device: DeviceTelemetry,
}

#[derive(Debug, Serialize)]
struct EvaluationResponse {
    event_id: String,
    fingerprint: String,
    risk_score: u32,
    verdict: &'static str,
    flags: Vec<&'static str>,
}

async fn handle_event(
    State(state): State<AppState>,
    Json(evt): Json<IncomingEvent>,
) -> impl IntoResponse {
    // 1. Проверка подписи и защита от replay-атак
    if let Err(reason) = state.guard.verify(
        HMAC_SECRET,
        &evt.event_id,
        evt.timestamp_secs,
        &evt.action,
        &evt.signature_hex,
    ) {
        state.events_counter.with_label_values(&["rejected_auth"]).inc();
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": reason })),
        )
            .into_response();
    }

    // 2. Фингерпринт и спайки IP
    let fp = RealtimeDetector::build_fingerprint(&evt.device);
    let window = Duration::from_secs(state.cfg.rate_limits.window_seconds);
    let ip_rate = state.detector.record_ip_rate(evt.ip, window);

    let mut total_score = 0;
    let mut all_flags = Vec::new();

    if ip_rate > state.cfg.rate_limits.max_events_per_ip {
        total_score += state.cfg.rate_limits.spike_score;
        all_flags.push("ip_rate_spike");
    }

    // 3. Проверка эмулятора / подмены окружения
    let (dev_score, dev_flags) = RealtimeDetector::analyze_device(&evt.device);
    total_score += dev_score;
    all_flags.extend(dev_flags);

    // 4. Поведенческий анализ
    let ts_ms = evt.timestamp_secs * 1000;
    let (beh_score, avg_delta_ms, beh_flags) = state.detector.analyze_behavior(&fp, &evt.action, ts_ms);
    total_score += beh_score;
    all_flags.extend(beh_flags);

    // 5. ML-скоринг аномалий (SmartCore + ArcSwap)
    let model = state.model.load();
    if predict_anomaly(&model, ip_rate as f64, avg_delta_ms, dev_score as f64) {
        total_score += 35;
        all_flags.push("ml_anomaly_detected");
    }

    let verdict = if total_score >= state.cfg.thresholds.block_score {
        "block"
    } else if total_score >= state.cfg.thresholds.challenge_score {
        "challenge"
    } else {
        "allow"
    };

    state.events_counter.with_label_values(&[verdict]).inc();

    if verdict != "allow" {
        warn!(event_id = %evt.event_id, verdict, total_score, ?all_flags, "Suspicious event");
    } else {
        info!(event_id = %evt.event_id, verdict, total_score, "Clean event");
    }

    (
        StatusCode::OK,
        Json(EvaluationResponse {
            event_id: evt.event_id,
            fingerprint: fp,
            risk_score: total_score,
            verdict,
            flags: all_flags,
        }),
    )
        .into_response()
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    encoder.encode(&state.registry.gather(), &mut buf).unwrap();
    (
        StatusCode::OK,
        [("content-type", encoder.format_type().to_string())],
        buf,
    )
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let cfg = Arc::new(RulesConfig::load("config/rules.toml"));
    let detector = Arc::new(RealtimeDetector::new());
    let registry = Registry::new();
    let events_counter = IntCounterVec::new(
        Opts::new("antifraud_events_total", "Processed events by verdict"),
        &["verdict"],
    )
    .unwrap();
    registry.register(Box::new(events_counter.clone())).unwrap();

    // Фоновая очистка скользящих окон IP раз в 30 секунд
    let cleanup_detector = Arc::clone(&detector);
    let window = Duration::from_secs(cfg.rate_limits.window_seconds);
    tokio::spawn(async move {
        let mut interval = time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            cleanup_detector.cleanup(window);
        }
    });

    let state = AppState {
        cfg,
        guard: Arc::new(ReplayGuard::new(60)),
        detector,
        model: Arc::new(ArcSwap::from_pointee(train_initial_model())),
        registry,
        events_counter,
    };

    let app = Router::new()
        .route("/v1/events", post(handle_event))
        .route("/metrics", get(metrics_handler))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    info!("Antifraud engine listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
