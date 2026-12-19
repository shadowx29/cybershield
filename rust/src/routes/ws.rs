use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    http::{HeaderMap, StatusCode},
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::AppState;

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    // Reject WebSocket upgrades from origins outside the allowlist.
    let origin = headers
        .get("sec-websocket-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let allowed = std::env::var("CORS_ORIGINS").unwrap_or_else(|_| {
        "https://localhost,https://localhost:3000,http://localhost:5173".into()
    });
    if !allowed.split(',').any(|o| o.trim() == origin) {
        return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
    }
    ws.on_upgrade(|socket| handle_socket(socket, state)).into_response()
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();

    // Create a broadcast channel for alerts
    let (tx, mut rx) = broadcast::channel::<Value>(100);

    // Spawn task to send messages from broadcast to websocket
    let send_task = tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            let text = serde_json::to_string(&msg).unwrap_or_default();
            if sender.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    });

    // Send welcome message
    let welcome = json!({
        "type": "connected",
        "message": "Connected to CyberShield AI real-time alerts",
        "timestamp": chrono::Utc::now().to_rfc3339()
    });
    let _ = tx.send(welcome);

    // Spawn task to query database for new alerts periodically
    let alert_state = state.clone();
    let alert_tx = tx.clone();
    let alert_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;

            // Check for new suspicious fraud scans
            let suspicious = sqlx::query!(
                r#"SELECT scan_type, risk_score, classification, created_at
                   FROM fraud_scans
                   WHERE is_suspicious = TRUE AND created_at > NOW() - INTERVAL '35 seconds'"#
            )
            .fetch_all(&alert_state.db)
            .await
            .unwrap_or_default();

            for scan in &suspicious {
                let alert = json!({
                    "type": "fraud_alert",
                    "severity": if scan.risk_score >= 70 { "critical" } else { "warning" },
                    "message": format!("Suspicious {} detected (risk: {})", scan.scan_type, scan.risk_score),
                    "data": {
                        "scan_type": scan.scan_type,
                        "risk_score": scan.risk_score,
                        "classification": scan.classification,
                    },
                    "timestamp": scan.created_at
                });
                let _ = alert_tx.send(alert);
            }

            // Check for new malicious URLs
            let malicious_urls = sqlx::query!(
                r#"SELECT url, risk_score, scanned_at
                   FROM url_scans
                   WHERE is_malicious = TRUE AND scanned_at > NOW() - INTERVAL '35 seconds'"#
            )
            .fetch_all(&alert_state.db)
            .await
            .unwrap_or_default();

            for url in &malicious_urls {
                let alert = json!({
                    "type": "url_threat",
                    "severity": "warning",
                    "message": format!("Malicious URL detected: {} (risk: {})", url.url, url.risk_score),
                    "data": {
                        "url": url.url,
                        "risk_score": url.risk_score,
                    },
                    "timestamp": url.scanned_at
                });
                let _ = alert_tx.send(alert);
            }

            // Check for new network alerts
            let network_alerts = sqlx::query!(
                r#"SELECT alert_type, severity, description, created_at
                   FROM network_alerts
                   WHERE created_at > NOW() - INTERVAL '35 seconds'"#
            )
            .fetch_all(&alert_state.db)
            .await
            .unwrap_or_default();

            for na in &network_alerts {
                let alert = json!({
                    "type": "network_alert",
                    "severity": na.severity,
                    "message": na.description,
                    "data": {
                        "alert_type": na.alert_type,
                    },
                    "timestamp": na.created_at
                });
                let _ = alert_tx.send(alert);
            }
        }
    });

    // Handle incoming messages (heartbeat, etc.)
    while let Some(msg) = receiver.next().await {
        match msg {
            Ok(Message::Text(text)) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                    if parsed["type"] == "ping" {
                        let pong = json!({ "type": "pong", "timestamp": chrono::Utc::now().to_rfc3339() });
                        let _ = tx.send(pong);
                    }
                }
            }
            Ok(Message::Close(_)) => break,
            _ => {}
        }
    }

    send_task.abort();
    alert_task.abort();
}
