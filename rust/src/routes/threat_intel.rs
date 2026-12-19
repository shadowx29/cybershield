use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct LookupRequest {
    pub value: String,
}

#[derive(Deserialize)]
pub struct HashLookupRequest {
    pub hash: String,
}

fn get_threat_level(score: i32) -> &'static str {
    match score {
        0..=15 => "clean",
        16..=35 => "low",
        36..=55 => "medium",
        56..=75 => "high",
        76..=100 => "critical",
        _ => "unknown",
    }
}

pub async fn lookup_ip(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LookupRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let ip = req.value.trim().to_string();

    // Validate IP
    let ip_parsed: std::net::IpAddr = ip.parse()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid IP address"))?;

    let mut score = 0;
    let mut findings: Vec<String> = Vec::new();

    // Check internal/private IPs
    if ip_parsed.is_loopback() {
        score += 10;
        findings.push("Loopback address".into());
    }
    if let std::net::IpAddr::V4(v4) = ip_parsed {
        if v4.is_private() {
            score += 5;
            findings.push("Private/internal IP address".into());
        }
    }
    if ip_parsed.is_unspecified() {
        score += 15;
        findings.push("Unspecified IP (0.0.0.0)".into());
    }

    // Check against threat intel database
    let known_threat = sqlx::query!(
        r#"SELECT threat_level, source, metadata FROM threat_intel_entries
           WHERE entry_type = 'ip' AND value = $1"#,
        ip
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(threat) = &known_threat {
        score += 70;
        findings.push(format!("Known malicious IP from source: {}", threat.source.clone().unwrap_or_default()));
    }

    // Check common malicious IP ranges (cloud abuse, VPN, proxy)
    let ip_str = ip.to_string();
    if ip_str.starts_with("185.") || ip_str.starts_with("45.155.") || ip_str.starts_with("103.147.") {
        score += 20;
        findings.push("IP is in commonly abused range".into());
    }

    // Check if it's a known hosting provider IP (many attacks come from VPS)
    let hosting_ranges = ["104.16.", "104.24.", "172.67.", "162.159.", "13.107."];
    for range in hosting_ranges {
        if ip_str.starts_with(range) {
            score += 10;
            findings.push("IP belongs to major cloud/hosting provider".into());
            break;
        }
    }

    // Lookup geolocation info (simplified)
    let geo_info = match reqwest::get(format!("http://ip-api.com/json/{}", ip)).await {
        Ok(resp) => resp.json::<serde_json::Value>().await.ok(),
        Err(_) => None,
    };

    let location = geo_info.as_ref().map(|g| {
        json!({
            "country": g["country"],
            "region": g["regionName"],
            "city": g["city"],
            "isp": g["isp"],
            "org": g["org"],
            "as": g["as"]
        })
    });

    // Store lookup
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO threat_history (lookup_type, lookup_value, result, threat_level, user_id)
           VALUES ('ip', $1, $2, $3, $4)"#
    )
    .bind(&ip)
    .bind(json!({ "score": score, "findings": findings, "location": location }))
    .bind(get_threat_level(score))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "ip": ip,
        "threat_score": score.min(100),
        "threat_level": get_threat_level(score),
        "is_malicious": score >= 50,
        "findings": findings,
        "location": location,
        "known_threat": known_threat.is_some()
    })))
}

pub async fn lookup_domain(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LookupRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let domain = req.value.trim().to_lowercase();
    let mut score = 0;
    let mut findings: Vec<String> = Vec::new();

    // Check against threat intel database
    let known_threat = sqlx::query!(
        r#"SELECT threat_level, source, metadata FROM threat_intel_entries
           WHERE entry_type = 'domain' AND value = $1"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(threat) = &known_threat {
        score += 70;
        findings.push(format!("Known malicious domain from: {}", threat.source.clone().unwrap_or_default()));
    }

    // Check phishing database
    let phishing_match = sqlx::query!(
        r#"SELECT threat_level, source FROM threat_intel_entries
           WHERE entry_type = 'phishing_domain' AND value = $1"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(phish) = &phishing_match {
        score += 80;
        findings.push(format!("Domain in phishing database (source: {})", phish.source.clone().unwrap_or_default()));
    }

    // Check domain characteristics
    let suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".win"];
    for tld in suspicious_tlds {
        if domain.ends_with(tld) {
            score += 25;
            findings.push(format!("Suspicious TLD: {}", tld));
            break;
        }
    }

    if domain.chars().filter(|c| c.is_numeric()).count() > 3 {
        score += 15;
        findings.push("Domain has excessive numbers".into());
    }

    if domain.contains("-") && domain.matches('-').count() > 2 {
        score += 10;
        findings.push("Domain has multiple hyphens".into());
    }

    // Store lookup
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO threat_history (lookup_type, lookup_value, result, threat_level, user_id)
           VALUES ('domain', $1, $2, $3, $4)"#
    )
    .bind(&domain)
    .bind(json!({ "score": score, "findings": findings }))
    .bind(get_threat_level(score))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "domain": domain,
        "threat_score": score.min(100),
        "threat_level": get_threat_level(score),
        "is_malicious": score >= 50,
        "findings": findings,
        "in_phishing_db": phishing_match.is_some(),
        "known_threat": known_threat.is_some()
    })))
}

pub async fn lookup_hash(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<HashLookupRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let hash = req.hash.trim().to_lowercase();

    // Validate hash format
    if hash.len() != 64 && hash.len() != 40 && hash.len() != 32 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid hash length. Use MD5 (32), SHA-1 (40), or SHA-256 (64)"));
    }

    let mut score = 0;
    let mut findings: Vec<String> = Vec::new();

    // Check against threat intel database
    let known_threat = sqlx::query!(
        r#"SELECT threat_level, source, metadata FROM threat_intel_entries
           WHERE entry_type = 'hash' AND value = $1"#,
        hash
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(threat) = &known_threat {
        score += 85;
        findings.push(format!("Known malware hash from: {}", threat.source.clone().unwrap_or_default()));
    }

    // Try VirusTotal API (if key available)
    let vt_key = std::env::var("VIRUSTOTAL_API_KEY").unwrap_or_default();
    if !vt_key.is_empty() {
        let vt_resp = reqwest::Client::new()
            .get(format!("https://www.virustotal.com/api/v3/files/{}", hash))
            .header("x-apikey", &vt_key)
            .send()
            .await;

        if let Ok(resp) = vt_resp {
            if let Ok(data) = resp.json::<serde_json::Value>().await {
                if let Some(attrs) = data["data"]["attributes"].as_object() {
                    let malicious = attrs["last_analysis_stats"]["malicious"].as_i64().unwrap_or(0);
                    let suspicious = attrs["last_analysis_stats"]["suspicious"].as_i64().unwrap_or(0);
                    let total = attrs["last_analysis_stats"]["total"].as_i64().unwrap_or(1);

                    if malicious > 0 {
                        score = ((malicious as f64 / total as f64) * 100.0) as i32;
                        findings.push(format!("VirusTotal: {}/{} engines flag as malicious", malicious, total));
                    }
                    if suspicious > 0 {
                        findings.push(format!("VirusTotal: {} engines flag as suspicious", suspicious));
                    }
                }
            }
        }
    }

    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO threat_history (lookup_type, lookup_value, result, threat_level, user_id)
           VALUES ('hash', $1, $2, $3, $4)"#
    )
    .bind(&hash)
    .bind(json!({ "score": score, "findings": findings }))
    .bind(get_threat_level(score))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "hash": hash,
        "threat_score": score.min(100),
        "threat_level": get_threat_level(score),
        "is_malicious": score >= 50,
        "findings": findings,
        "virustotal_checked": !vt_key.is_empty()
    })))
}

pub async fn check_phishing_db(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let domain = req.value.trim().to_lowercase();

    // Check in our phishing database
    let entry = sqlx::query!(
        r#"SELECT threat_level, source, first_seen, last_seen, metadata
           FROM threat_intel_entries WHERE entry_type IN ('phishing_domain', 'phishing_url')
           AND value = $1"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    // Also check partial match
    let like_pattern = format!("%{}%", domain.split('.').next().unwrap_or(&domain));
    let similar = sqlx::query(
        r#"SELECT value, threat_level, source FROM threat_intel_entries
           WHERE entry_type = 'phishing_domain' AND value LIKE $1
           LIMIT 5"#,
    )
    .bind(&like_pattern)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let is_phishing = entry.is_some();

    Ok(ok(json!({
        "domain": domain,
        "is_phishing": is_phishing,
        "threat_entry": entry.as_ref().map(|e| json!({
            "threat_level": e.threat_level,
            "source": e.source,
            "first_seen": e.first_seen,
            "last_seen": e.last_seen,
        })),
        "similar_entries": crate::utils::response::rows_to_json(&similar),
        "database_size": sqlx::query_scalar(
            "SELECT COUNT(*) FROM threat_intel_entries WHERE entry_type LIKE 'phishing%'"
        )
            .fetch_one(&state.db)
            .await
            .unwrap_or(Some(0))
            .unwrap_or(0)
    })))
}

pub async fn get_feeds(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let feeds = sqlx::query(
        r#"SELECT entry_type, COUNT(*) as count, MAX(last_seen) as last_update
           FROM threat_intel_entries GROUP BY entry_type ORDER BY count DESC"#,
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let total: i64 = feeds
        .iter()
        .filter_map(|f| f.try_get::<i64, _>("count").ok())
        .sum();

    Ok(ok(json!({
        "feeds": crate::utils::response::rows_to_json(&feeds),
        "total_entries": total
    })))
}

pub async fn get_history(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let history = sqlx::query(
        r#"SELECT id, lookup_type, lookup_value, threat_level, created_at
           FROM threat_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "history": crate::utils::response::rows_to_json(&history) })))
}

pub async fn get_dashboard(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let total_entries: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM threat_intel_entries"#
    ).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    let by_type = sqlx::query(
        r#"SELECT entry_type, COUNT(*) as count FROM threat_intel_entries GROUP BY entry_type"#
    ).fetch_all(&state.db).await.unwrap_or_default();

    let by_level = sqlx::query(
        r#"SELECT threat_level, COUNT(*) as count FROM threat_intel_entries GROUP BY threat_level"#
    ).fetch_all(&state.db).await.unwrap_or_default();

    let recent_lookups: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM threat_history WHERE created_at > NOW() - INTERVAL '24 hours'"#
    ).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    let malicious_found: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM threat_history WHERE threat_level IN ('high', 'critical') AND created_at > NOW() - INTERVAL '24 hours'"#
    ).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    Ok(ok(json!({
        "total_threat_entries": total_entries,
        "entries_by_type": crate::utils::response::rows_to_json(&by_type),
        "entries_by_level": crate::utils::response::rows_to_json(&by_level),
        "lookups_last_24h": recent_lookups,
        "malicious_found_last_24h": malicious_found
    })))
}
