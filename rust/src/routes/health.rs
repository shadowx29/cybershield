use axum::Json;
use serde_json::{json, Value};

pub async fn health_check() -> Json<Value> {
    Json(json!({
        "status": "healthy",
        "service": "CyberShield AI",
        "version": "0.1.0",
        "licensed": crate::license::status().valid,
        "timestamp": chrono::Utc::now().to_rfc3339()
    }))
}

/// Public, read-only licence status (allowed even when the licence check fails).
pub async fn license_status() -> Json<Value> {
    let s = crate::license::status();
    Json(json!({
        "valid": s.valid,
        "product": "cybershield-ai",
        "licensee": s.licensee,
        "expires_at": s.expires_at,
        "machine_bound": s.machine_bound,
        "reason": s.reason
    }))
}

pub async fn index() -> Json<Value> {
    Json(json!({
        "name": "CyberShield AI API",
        "description": "Intelligent Cyber Threat Detection and Digital Fraud Protection Platform",
        "version": "0.1.0",
        "modules": [
            "AI-powered fraud detection",
            "URL security scanner",
            "APK security scanner",
            "QR code security scanner",
            "UPI & payment fraud detection",
            "Digital arrest protection",
            "Cyber threat intelligence",
            "Network security monitoring",
            "Digital forensics",
            "Browser security extension API",
            "AI screenshot & voice analysis",
            "Cybercrime reporting",
            "Cybersecurity learning centre",
            "Advanced user dashboard",
            "Admin / SOC dashboard"
        ],
        "docs": "/api/v1"
    }))
}
