use dashmap::DashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    requests: Arc<DashMap<String, (usize, Instant)>>,
    max_requests: usize,
    window: Duration,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self {
            requests: Arc::new(DashMap::new()),
            max_requests,
            window: Duration::from_secs(window_secs),
        }
    }

    pub fn is_allowed(&self, key: &str) -> bool {
        let now = Instant::now();

        match self.requests.get_mut(key) {
            Some(mut entry) => {
                let (count, last_reset) = *entry.value();
                if now.duration_since(last_reset) > self.window {
                    *entry.value_mut() = (1, now);
                    true
                } else if count < self.max_requests {
                    *entry.value_mut() = (count + 1, last_reset);
                    true
                } else {
                    false
                }
            }
            None => {
                self.requests.insert(key.to_string(), (1, now));
                true
            }
        }
    }

    pub fn remaining(&self, key: &str) -> usize {
        match self.requests.get(key) {
            Some(entry) => {
                let (count, last_reset) = *entry.value();
                if Instant::now().duration_since(last_reset) > self.window {
                    self.max_requests
                } else {
                    self.max_requests.saturating_sub(count)
                }
            }
            None => self.max_requests,
        }
    }
}

// Global rate limiters (limits configurable via env, useful for tests)
pub static AUTH_RATE_LIMITER: once_cell::sync::Lazy<RateLimiter> = once_cell::sync::Lazy::new(|| {
    let max: usize = std::env::var("RATE_LIMIT_AUTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    RateLimiter::new(max, 60) // default: 10 requests per minute
});

pub static API_RATE_LIMITER: once_cell::sync::Lazy<RateLimiter> = once_cell::sync::Lazy::new(|| {
    let max: usize = std::env::var("RATE_LIMIT_API")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    RateLimiter::new(max, 60) // default: 100 requests per minute
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_allows_up_to_max_then_blocks() {
        let limiter = RateLimiter::new(3, 60);
        assert!(limiter.is_allowed("test-ip"));
        assert!(limiter.is_allowed("test-ip"));
        assert!(limiter.is_allowed("test-ip"));
        assert!(!limiter.is_allowed("test-ip"), "4th request in window must be blocked");
        assert_eq!(limiter.remaining("test-ip"), 0);
        // Different key is unaffected
        assert!(limiter.is_allowed("other-ip"));
    }

    #[test]
    fn limiter_resets_after_window() {
        let limiter = RateLimiter::new(2, 1); // 1-second window
        assert!(limiter.is_allowed("ip"));
        assert!(limiter.is_allowed("ip"));
        assert!(!limiter.is_allowed("ip"));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(limiter.is_allowed("ip"), "window expired -> allowed again");
    }
}
