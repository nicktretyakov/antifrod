use moka::sync::Cache;
use ring::hmac;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct ReplayGuard {
    seen_ids: Cache<String, ()>,
    max_skew_secs: u64,
}

impl ReplayGuard {
    pub fn new(max_skew_secs: u64) -> Self {
        Self {
            seen_ids: Cache::builder()
                .max_capacity(200_000)
                .time_to_live(Duration::from_secs(max_skew_secs * 2))
                .build(),
            max_skew_secs,
        }
    }

    pub fn verify(
        &self,
        secret: &[u8],
        event_id: &str,
        timestamp_secs: u64,
        action: &str,
        signature_hex: &str,
    ) -> Result<(), &'static str> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock_error")?
            .as_secs();

        if now.abs_diff(timestamp_secs) > self.max_skew_secs {
            return Err("timestamp_out_of_window");
        }

        let sig_bytes = hex::decode(signature_hex).map_err(|_| "invalid_hex")?;
        let payload = format!("{event_id}:{timestamp_secs}:{action}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);

        hmac::verify(&key, payload.as_bytes(), &sig_bytes)
            .map_err(|_| "invalid_signature")?;

        if self.seen_ids.contains_key(event_id) {
            return Err("replay_detected");
        }
        self.seen_ids.insert(event_id.to_string(), ());

        Ok(())
    }
}
