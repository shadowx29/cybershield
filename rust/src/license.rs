//! Offline licence check for the Rust backend — the same key format and Ed25519 public
//! key as the Java backend (`LicenseService`), so one `LICENSE_KEY` works for both.
//!
//! Key format: `CS1.<base64url(payload JSON)>.<base64url(Ed25519 signature)>`, signature
//! over the raw payload JSON bytes. Only the public key lives in the repo; the private
//! key is held by the copyright owner. Without a valid key every request except
//! `/health`, `/` and `/api/license` is answered with `403 UNLICENSED_COPY`.

use base64::Engine;
use once_cell::sync::Lazy;
use ring::signature;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Raw 32-byte Ed25519 public key (hex) — identical to the key embedded in the Java backend.
const PUBLIC_KEY_RAW_HEX: &str = "e6fc637b318f3b651d16c07b0997846c7e7b6d3ced4887cc4129042886b0afb4";
const PRODUCT: &str = "cybershield-ai";
const PREFIX: &str = "CS1";

/// SHA-256 (hex) of the base64url signature segment of licence keys that have been
/// withdrawn. Mirrors `LicenseService.REVOKED_SIGNATURE_SHA256` in the Java backend.
const REVOKED_SIGNATURE_SHA256: [&str; 2] = [
    // Old portable "self-host" key (no machine or instance binding), revoked 2026-12-31.
    "35d373dfebc9ae0643745d108fedd4ea8e3194552915b5da05ded6b8fa8ad7d6",
    // Old unbound owner key (instance "primary"), superseded by the machine-bound key.
    "f8d4339e8802529fb6f8de07b824132975666ba5e0bd8ae194286bc677ae4e32",
];

fn revoked_signature(signature_b64: &str) -> bool {
    let digest = hex::encode(Sha256::digest(signature_b64.as_bytes()));
    REVOKED_SIGNATURE_SHA256.iter().any(|r| r.eq_ignore_ascii_case(&digest))
}

#[derive(Clone, Serialize)]
pub struct LicenseStatus {
    pub valid: bool,
    pub licensee: Option<String>,
    pub expires_at: Option<i64>,
    pub machine_bound: Option<bool>,
    pub reason: String,
}

impl LicenseStatus {
    fn invalid(reason: &str) -> Self {
        LicenseStatus {
            valid: false,
            licensee: None,
            expires_at: None,
            machine_bound: None,
            reason: reason.to_string(),
        }
    }
}

static STATUS: Lazy<LicenseStatus> = Lazy::new(|| {
    let st = verify(&read_key());
    if st.valid {
        tracing::info!(
            "Licence valid for '{}' (machine-bound: {}, expires: {})",
            st.licensee.as_deref().unwrap_or(""),
            st.machine_bound.unwrap_or(false),
            st.expires_at.unwrap_or(0)
        );
    } else {
        tracing::warn!(
            "LICENCE CHECK FAILED: {}. The API will refuse requests until a valid licence is installed.",
            st.reason
        );
    }
    st
});

/// Verified licence state (checked once, lazily on first use).
pub fn status() -> &'static LicenseStatus {
    &STATUS
}

fn read_key() -> String {
    if let Ok(k) = std::env::var("LICENSE_KEY") {
        let k = k.trim();
        if !k.is_empty() {
            return k.to_string();
        }
    }
    if let Ok(f) = std::env::var("LICENSE_KEY_FILE") {
        let f = f.trim();
        if !f.is_empty() {
            if let Ok(k) = std::fs::read_to_string(f) {
                return k.trim().to_string();
            }
        }
    }
    String::new()
}

/// First 32 hex chars of SHA-256 over /etc/machine-id with all whitespace removed.
fn machine_fingerprint() -> Option<String> {
    let file = std::env::var("LICENSE_MACHINE_ID_FILE").unwrap_or_else(|_| "/etc/machine-id".into());
    let raw: String = std::fs::read_to_string(file.trim())
        .ok()?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if raw.is_empty() {
        return None;
    }
    let digest = Sha256::digest(raw.as_bytes());
    Some(hex::encode(digest)[..32].to_string())
}

fn verify(key: &str) -> LicenseStatus {
    if key.is_empty() {
        return LicenseStatus::invalid("No licence key found. Set LICENSE_KEY in .env.");
    }
    let parts: Vec<&str> = key.split('.').collect();
    if parts.len() != 3 || parts[0] != PREFIX {
        return LicenseStatus::invalid("Licence key is malformed.");
    }
    if revoked_signature(parts[2]) {
        return LicenseStatus::invalid("Licence has been revoked.");
    }
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (payload, sig) = match (b64.decode(parts[1]), b64.decode(parts[2])) {
        (Ok(p), Ok(s)) => (p, s),
        _ => return LicenseStatus::invalid("Licence key is malformed."),
    };

    let pubkey = match hex::decode(PUBLIC_KEY_RAW_HEX) {
        Ok(k) => k,
        Err(_) => return LicenseStatus::invalid("Licence key could not be verified."),
    };
    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, pubkey);
    if verifier.verify(&payload, &sig).is_err() {
        return LicenseStatus::invalid("Licence signature is invalid.");
    }

    let p: Value = match serde_json::from_slice(&payload) {
        Ok(v) => v,
        Err(_) => return LicenseStatus::invalid("Licence key could not be verified."),
    };
    if p.get("product").and_then(|v| v.as_str()) != Some(PRODUCT) {
        return LicenseStatus::invalid("Licence is for a different product.");
    }

    let exp = p.get("exp").and_then(|v| v.as_i64()).unwrap_or(0);
    if exp <= 0 {
        return LicenseStatus::invalid("Licence has no expiry date.");
    }
    if chrono::Utc::now().timestamp() > exp {
        return LicenseStatus::invalid("Licence has expired.");
    }

    let claim_instance = p.get("instance").and_then(|v| v.as_str()).unwrap_or("");
    let instance = std::env::var("LICENSE_INSTANCE").unwrap_or_default();
    let instance = instance.trim();
    if !claim_instance.is_empty() && !instance.is_empty() && claim_instance != instance {
        return LicenseStatus::invalid("Licence is for a different instance.");
    }

    let mut machine_bound = false;
    let claim_machine = p.get("machine").and_then(|v| v.as_str()).unwrap_or("");
    if !claim_machine.is_empty() {
        machine_bound = true;
        match machine_fingerprint() {
            None => {
                return LicenseStatus::invalid(
                    "Licence is bound to a machine, but this host's machine-id could not be read.",
                )
            }
            Some(local) if !local.eq_ignore_ascii_case(claim_machine) => {
                return LicenseStatus::invalid("Licence is bound to a different machine.")
            }
            _ => {}
        }
    }

    LicenseStatus {
        valid: true,
        licensee: Some(p.get("licensee").and_then(|v| v.as_str()).unwrap_or("").to_string()),
        expires_at: Some(exp),
        machine_bound: Some(machine_bound),
        reason: "Licence valid".to_string(),
    }
}

/// Refuse every request while the installed licence is missing, invalid, expired or
/// bound to another machine. `/health` stays open so Docker health checks still work.
pub async fn license_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{Method, StatusCode};
    use axum::response::IntoResponse;

    let path = req.uri().path();
    let open = req.method() == Method::OPTIONS
        || path == "/health"
        || path == "/"
        || path == "/api/license";
    if open || status().valid {
        return next.run(req).await;
    }
    let st = status();
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": true,
            "code": "UNLICENSED_COPY",
            "message": format!("Unlicensed copy of CyberShield AI — {}", st.reason)
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_key() -> Option<String> {
        match std::env::var("LICENSE_KEY") {
            Ok(k) if !k.trim().is_empty() => Some(k.trim().to_string()),
            _ => None,
        }
    }

    #[test]
    fn rejects_missing_and_malformed_keys() {
        assert!(!verify("").valid);
        assert!(!verify("not-a-key").valid);
        assert!(!verify("CS1.abc.def").valid);
        assert!(!verify("CS2.abc.def").valid);
    }

    #[test]
    fn flags_revoked_signature_hashes() {
        assert!(revoked_signature("not-really-a-signature") == false);
        for digest in REVOKED_SIGNATURE_SHA256 {
            assert_eq!(digest.len(), 64);
            assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn rejects_tampered_signature() {
        let Some(key) = real_key() else { return };
        let mut tampered = key.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        let st = verify(&tampered);
        assert!(!st.valid, "tampered key must be rejected");
    }

    #[test]
    fn accepts_real_key_issued_by_the_owner_script() {
        let Some(key) = real_key() else { return };
        let st = verify(&key);
        assert!(st.valid, "expected a valid licence, got: {}", st.reason);
        assert!(st.machine_bound.unwrap_or(false), "expected machine binding");
    }
}
