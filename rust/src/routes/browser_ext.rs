use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::ok;
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct CheckUrlRequest {
    pub url: String,
    pub tab_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ReputationRequest {
    pub domain: String,
}

#[derive(Deserialize)]
pub struct SafeBrowsingRequest {
    pub url: String,
}

#[derive(Deserialize)]
pub struct ReportSiteRequest {
    pub url: String,
    pub reason: String,
    pub category: Option<String>,
}

fn get_risk_level(score: i32) -> &'static str {
    match score {
        0..=15 => "safe",
        16..=35 => "low_risk",
        36..=55 => "medium_risk",
        56..=75 => "high_risk",
        76..=100 => "critical",
        _ => "unknown",
    }
}

pub async fn check_url(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CheckUrlRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // Reuse URL scanner engine
    let (score, categories, explanations) = crate::routes::url_scanner::analyze_url_risk_public(&req.url);
    let _risk_level = get_risk_level(score);
    let _is_malicious = score >= 50;

    // Check threat intel database
    let domain = req.url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").to_lowercase();
    let known_threat = sqlx::query!(
        r#"SELECT threat_level, source FROM threat_intel_entries
           WHERE value = $1 AND entry_type IN ('domain', 'phishing_domain')"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let final_score = if known_threat.is_some() {
        (score + 40).min(100)
    } else {
        score
    };

    Ok(ok(json!({
        "url": req.url,
        "risk_score": final_score,
        "risk_level": get_risk_level(final_score),
        "is_safe": final_score < 40,
        "is_malicious": final_score >= 50,
        "categories": categories,
        "explanation": explanations,
        "known_threat": known_threat.is_some(),
        "browser_action": if final_score >= 50 {
            json!({ "action": "block", "message": "🚫 Warning: This site is potentially dangerous!" })
        } else if final_score >= 30 {
            json!({ "action": "warn", "message": "⚠️ Caution: This site has some risk indicators." })
        } else {
            json!({ "action": "allow", "message": "✅ Site appears safe." })
        }
    })))
}

pub async fn check_reputation(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ReputationRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let domain = req.domain.to_lowercase();

    // Check our database
    let known = sqlx::query!(
        r#"SELECT threat_level, source, metadata, first_seen
           FROM threat_intel_entries WHERE value = $1"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    // Check URL scanner engine
    let (score, _, _) = crate::routes::url_scanner::analyze_url_risk_public(&format!("https://{}", domain));

    let reputation_score = if known.is_some() {
        (score + 50).min(100)
    } else {
        score
    };

    Ok(ok(json!({
        "domain": domain,
        "reputation_score": reputation_score,
        "reputation": if reputation_score >= 70 { "malicious" }
            else if reputation_score >= 40 { "suspicious" }
            else if reputation_score >= 20 { "questionable" }
            else { "good" },
        "known_threat": known.is_some(),
        "threat_info": known.as_ref().map(|k| json!({
            "threat_level": k.threat_level,
            "source": k.source,
            "first_seen": k.first_seen,
        })),
        "categories": if known.is_some() { known.as_ref().and_then(|k| k.metadata.as_ref()).map(|m| m["categories"].clone()).unwrap_or(json!([])) } else { json!([]) }
    })))
}

pub async fn safe_browsing_check(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SafeBrowsingRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let url = req.url.to_lowercase();
    let mut score = 0;
    let mut threats: Vec<String> = Vec::new();

    // Check against our threat database
    let domain = url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let known = sqlx::query!(
        r#"SELECT entry_type, threat_level FROM threat_intel_entries WHERE value = $1"#,
        domain
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if let Some(k) = known {
        score += 70;
        threats.push(format!("Known {} (threat level: {})", k.entry_type, k.threat_level.unwrap_or_default()));
    }

    // Check URL patterns
    let (url_score, _, url_expl) = crate::routes::url_scanner::analyze_url_risk_public(&url);
    score += url_score / 2;
    threats.extend(url_expl);

    // Check Google Safe Browsing API if available
    let gs_key = std::env::var("GOOGLE_SAFE_BROWSING_KEY").unwrap_or_default();
    let mut gs_checked = false;

    if !gs_key.is_empty() {
        let client = reqwest::Client::new();
        let resp = client.post(format!("https://safebrowsing.googleapis.com/v4/threatMatches:find?key={}", gs_key))
            .json(&json!({
                "client": { "clientId": "cybershield", "clientVersion": "1.0" },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{ "url": url }]
                }
            }))
            .send()
            .await;

        if let Ok(r) = resp {
            if let Ok(data) = r.json::<serde_json::Value>().await {
                gs_checked = true;
                if data["matches"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                    score += 80;
                    threats.push("Flagged by Google Safe Browsing".to_string());
                }
            }
        }
    }

    let final_score = score.min(100);

    Ok(ok(json!({
        "url": req.url,
        "threat_score": final_score,
        "threat_level": get_risk_level(final_score),
        "is_safe": final_score < 40,
        "threats": threats,
        "google_safe_browsing_checked": gs_checked,
        "recommendation": if final_score >= 50 {
            "🚫 BLOCK: Do not visit this site."
        } else if final_score >= 30 {
            "⚠️ WARN: Proceed with caution."
        } else {
            "✅ ALLOW: Site appears safe."
        }
    })))
}

pub async fn report_site(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ReportSiteRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let domain = req.url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").to_lowercase();

    // Add to threat intelligence
    let _ = sqlx::query(
        r#"INSERT INTO threat_intel_entries (entry_type, value, threat_level, source, metadata)
           VALUES ('phishing_domain', $1, 'medium', 'user_report', $2)
           ON CONFLICT (entry_type, value) DO UPDATE SET last_seen = NOW(), metadata = $2"#
    )
    .bind(&domain)
    .bind(json!({ "url": req.url, "reason": req.reason, "category": req.category, "reported_by": uid }))
    .execute(&state.db)
    .await;

    // Add to audit log
    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'report_site', 'url', $2, $3)"#
    )
    .bind(uid)
    .bind(&req.url)
    .bind(json!({ "reason": req.reason }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Site reported successfully. Thank you for helping protect the community!",
        "domain": domain,
        "report_id": uuid::Uuid::new_v4().to_string(),
        "note": "This domain has been added to our threat database."
    })))
}
