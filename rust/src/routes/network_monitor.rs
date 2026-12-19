use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct TrafficAnalyzeRequest {
    pub connections: Vec<ConnectionInfo>,
}

#[derive(Deserialize, serde::Serialize)]
pub struct ConnectionInfo {
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub duration_secs: u64,
}

#[derive(Deserialize)]
pub struct PortScanRequest {
    pub connections: Vec<ConnectionInfo>,
}

#[derive(Deserialize)]
pub struct DnsAnomalyRequest {
    pub queries: Vec<DnsQuery>,
}

#[derive(Deserialize, serde::Serialize)]
pub struct DnsQuery {
    pub domain: String,
    pub query_type: String,
    pub response_code: String,
    pub timestamp: String,
}

#[derive(Deserialize)]
pub struct IpAnalysisRequest {
    pub ip: String,
    pub connections: Option<Vec<ConnectionInfo>>,
}

fn get_severity(score: i32) -> &'static str {
    match score {
        0..=20 => "info",
        21..=40 => "low",
        41..=60 => "medium",
        61..=80 => "high",
        81..=100 => "critical",
        _ => "unknown",
    }
}

pub async fn analyze_traffic(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TrafficAnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let mut alerts: Vec<Value> = Vec::new();
    let mut score = 0;

    for conn in &req.connections {
        // Check for data exfiltration (large outbound, small inbound)
        if conn.bytes_out > 10_000_000 && conn.bytes_in < 1_000_000 {
            score += 30;
            alerts.push(json!({
                "type": "potential_exfiltration",
                "severity": "high",
                "src_ip": conn.src_ip,
                "dst_ip": conn.dst_ip,
                "description": format!("Large outbound transfer: {} bytes out, {} bytes in", conn.bytes_out, conn.bytes_in),
                "score": 30
            }));
        }

        // Check for common attack ports
        let suspicious_ports: Vec<u16> = vec![22, 23, 3389, 4444, 5555, 6667, 8080, 8443, 9001, 31337];
        if suspicious_ports.contains(&conn.dst_port) && conn.src_ip != "127.0.0.1" && !is_private_ip(&conn.src_ip) {
            score += 20;
            alerts.push(json!({
                "type": "suspicious_port",
                "severity": "medium",
                "src_ip": conn.src_ip,
                "dst_ip": conn.dst_ip,
                "dst_port": conn.dst_port,
                "description": format!("Connection to commonly exploited port {}", conn.dst_port),
                "score": 20
            }));
        }

        // Check for rapid connections (potential scanning)
        if conn.duration_secs < 1 && conn.bytes_out == 0 {
            score += 15;
            alerts.push(json!({
                "type": "rapid_connection",
                "severity": "low",
                "src_ip": conn.src_ip,
                "dst_ip": conn.dst_ip,
                "description": "Rapid connection with no data — possible scan",
                "score": 15
            }));
        }

        // Check for C2 communication patterns (small, periodic)
        if conn.bytes_out > 100 && conn.bytes_out < 10_000 && conn.bytes_in > 100 && conn.bytes_in < 10_000 {
            // Could be C2 beaconing - flag for review
            score += 10;
        }

        // Check for connections to known suspicious ports
        if conn.dst_port == 4444 || conn.dst_port == 31337 || conn.dst_port == 6667 {
            score += 35;
            alerts.push(json!({
                "type": "known_malicious_port",
                "severity": "critical",
                "src_ip": conn.src_ip,
                "dst_ip": conn.dst_ip,
                "dst_port": conn.dst_port,
                "description": format!("Connection to well-known attack port {}", conn.dst_port),
                "score": 35
            }));
        }
    }

    // Store alerts
    for alert in &alerts {
        let _ = sqlx::query(
            r#"INSERT INTO network_alerts (alert_type, severity, description, source_ip, details, user_id)
               VALUES ($1, $2, $3, $4, $5, $6)"#
        )
        .bind(alert["type"].as_str().unwrap_or("unknown"))
        .bind(alert["severity"].as_str().unwrap_or("medium"))
        .bind(alert["description"].as_str().unwrap_or(""))
        .bind(alert["src_ip"].as_str().unwrap_or(""))
        .bind(alert)
        .bind(uid)
        .execute(&state.db)
        .await.ok();
    }

    Ok(ok(json!({
        "total_connections": req.connections.len(),
        "alerts_generated": alerts.len(),
        "overall_score": score.min(100),
        "severity": get_severity(score),
        "alerts": alerts
    })))
}

pub async fn suspicious_connections(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let alerts = sqlx::query(
        r#"SELECT id, alert_type, severity, description, source_ip, is_resolved, created_at
           FROM network_alerts WHERE user_id = $1 AND is_resolved = FALSE
           ORDER BY created_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Ok(ok(json!({ "alerts": crate::utils::response::rows_to_json(&alerts), "count": alerts.len() })))
}

pub async fn detect_port_scan(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<PortScanRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // Group connections by source IP
    let mut ip_connections: std::collections::HashMap<String, Vec<&ConnectionInfo>> = std::collections::HashMap::new();

    for conn in &req.connections {
        ip_connections.entry(conn.src_ip.clone()).or_default().push(conn);
    }

    let mut scans_detected: Vec<Value> = Vec::new();

    for (src_ip, conns) in &ip_connections {
        let unique_ports: std::collections::HashSet<u16> = conns.iter().map(|c| c.dst_port).collect();
        let unique_destinations: std::collections::HashSet<&str> = conns.iter().map(|c| c.dst_ip.as_str()).collect();

        // Port scan: many ports from same source to same destination
        if unique_ports.len() >= 10 {
            let dest_ports: std::collections::HashMap<&str, std::collections::HashSet<u16>> = conns.iter()
                .fold(std::collections::HashMap::new(), |mut acc, c| {
                    acc.entry(c.dst_ip.as_str()).or_default().insert(c.dst_port);
                    acc
                });

            for (dst_ip, ports) in dest_ports {
                if ports.len() >= 10 {
                    scans_detected.push(json!({
                        "type": "port_scan",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "ports_scanned": ports.len(),
                        "severity": if ports.len() >= 100 { "critical" } else if ports.len() >= 50 { "high" } else { "medium" },
                        "description": format!("{} scanned {} ports on {}", src_ip, ports.len(), dst_ip)
                    }));
                }
            }
        }

        // Horizontal scan: many destinations, same port
        if unique_destinations.len() >= 10 {
            let port_destinations: std::collections::HashMap<u16, std::collections::HashSet<&str>> = conns.iter()
                .fold(std::collections::HashMap::new(), |mut acc, c| {
                    acc.entry(c.dst_port).or_default().insert(c.dst_ip.as_str());
                    acc
                });

            for (port, dests) in port_destinations {
                if dests.len() >= 10 {
                    scans_detected.push(json!({
                        "type": "horizontal_scan",
                        "src_ip": src_ip,
                        "port": port,
                        "destinations_scanned": dests.len(),
                        "severity": if dests.len() >= 50 { "critical" } else { "high" },
                        "description": format!("{} scanned port {} on {} hosts", src_ip, port, dests.len())
                    }));
                }
            }
        }
    }

    Ok(ok(json!({
        "scans_detected": scans_detected.len(),
        "scans": scans_detected
    })))
}

pub async fn detect_dns_anomaly(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<DnsAnomalyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut anomalies: Vec<Value> = Vec::new();

    // Check for DNS tunneling (long domain names, unusual query types)
    for query in &req.queries {
        // Long subdomain (potential DNS tunneling)
        if query.domain.split('.').next().unwrap_or("").len() > 50 {
            anomalies.push(json!({
                "type": "dns_tunneling_suspect",
                "domain": query.domain,
                "severity": "high",
                "description": "Unusually long subdomain — potential DNS tunneling"
            }));
        }

        // High frequency of NXDOMAIN (domain generation algorithm)
        if query.response_code == "NXDOMAIN" {
            // Check if this is part of a pattern
            let nxdomain_count = req.queries.iter().filter(|q| q.response_code == "NXDOMAIN").count();
            if nxdomain_count > req.queries.len() / 2 {
                anomalies.push(json!({
                    "type": "dga_suspect",
                    "domain": query.domain,
                    "severity": "high",
                    "description": format!("High NXDOMAIN rate ({}/{}) — potential Domain Generation Algorithm", nxdomain_count, req.queries.len())
                }));
                break; // Only report once
            }
        }

        // Unusual record types
        if query.query_type == "TXT" || query.query_type == "NULL" || query.query_type == "CNAME" {
            let txt_count = req.queries.iter().filter(|q| q.query_type == "TXT").count();
            if txt_count > 20 {
                anomalies.push(json!({
                    "type": "excessive_txt_records",
                    "domain": query.domain,
                    "severity": "medium",
                    "description": format!("{} TXT queries — could indicate DNS tunneling or C2", txt_count)
                }));
                break;
            }
        }

        // DGA-like domains (random-looking)
        let domain_name = query.domain.split('.').next().unwrap_or("");
        let vowel_count = domain_name.chars().filter(|c| "aeiou".contains(*c)).count();
        let total_alpha = domain_name.chars().filter(|c| c.is_alphabetic()).count();
        if total_alpha > 10 && (vowel_count as f64 / total_alpha as f64) < 0.2 {
            anomalies.push(json!({
                "type": "dga_domain",
                "domain": query.domain,
                "severity": "medium",
                "description": "Domain name has unusually low vowel ratio — possible DGA-generated"
            }));
        }
    }

    Ok(ok(json!({
        "total_queries": req.queries.len(),
        "anomalies_detected": anomalies.len(),
        "anomalies": anomalies
    })))
}

pub async fn unknown_devices(
    State(_state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // This would typically integrate with network monitoring tools
    // For now, return the framework for device tracking
    Ok(ok(json!({
        "message": "Network device discovery endpoint",
        "note": "Integrate with network scanning tools or agent for real device discovery",
        "devices": []
    })))
}

pub async fn analyze_ip(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IpAnalysisRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let ip = req.ip.clone();
    let mut score = 0;
    let mut findings: Vec<String> = Vec::new();

    // Parse IP
    if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
        if addr.is_loopback() {
            findings.push("Loopback address (localhost)".into());
        } else if let std::net::IpAddr::V4(v4) = addr {
            if v4.is_private() {
                findings.push("Private network address".into());
            } else if v4.is_broadcast() {
                score += 15;
                findings.push("Broadcast address".into());
            }
        } else if addr.is_unspecified() {
            score += 20;
            findings.push("Unspecified address (0.0.0.0)".into());
        }
    } else {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid IP address"));
    }

    // Check connection patterns if provided
    if let Some(connections) = &req.connections {
        let outbound: Vec<&ConnectionInfo> = connections.iter()
            .filter(|c| c.src_ip == ip)
            .collect();

        let inbound: Vec<&ConnectionInfo> = connections.iter()
            .filter(|c| c.dst_ip == ip)
            .collect();

        // Check for beaconing (regular interval connections)
        let unique_destinations: std::collections::HashSet<&str> = outbound.iter().map(|c| c.dst_ip.as_str()).collect();
        if unique_destinations.len() > 20 {
            score += 30;
            findings.push(format!("Connects to {} different destinations — possible scanning or C2", unique_destinations.len()));
        }

        // Data volume analysis
        let total_out: u64 = outbound.iter().map(|c| c.bytes_out).sum();
        let _total_in: u64 = inbound.iter().map(|c| c.bytes_in).sum();

        if total_out > 100_000_000 {
            score += 25;
            findings.push(format!("High outbound data: {} MB — possible exfiltration", total_out / 1_000_000));
        }
    }

    // Check threat intel
    let known = sqlx::query!(
        r#"SELECT threat_level, source FROM threat_intel_entries WHERE entry_type = 'ip' AND value = $1"#,
        ip
    ).fetch_optional(&state.db).await.ok().flatten();

    if known.is_some() {
        score += 70;
        findings.push("IP found in threat intelligence database".into());
    }

    Ok(ok(json!({
        "ip": ip,
        "risk_score": score.min(100),
        "severity": get_severity(score),
        "findings": findings,
        "known_threat": known.is_some()
    })))
}

pub async fn get_alerts(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let alerts = sqlx::query(
        r#"SELECT id, alert_type, severity, description, source_ip, is_resolved, created_at
           FROM network_alerts WHERE user_id = $1
           ORDER BY created_at DESC LIMIT 100"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Ok(ok(json!({ "alerts": crate::utils::response::rows_to_json(&alerts) })))
}

fn is_private_ip(ip: &str) -> bool {
    ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("172.") || ip.starts_with("127.")
}
