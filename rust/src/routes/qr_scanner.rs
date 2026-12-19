use axum::{
    extract::{Multipart, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct AnalyzeQrRequest {
    pub content: String,
}

#[derive(Deserialize)]
pub struct PaymentQrRequest {
    pub content: String,
    pub expected_payee: Option<String>,
}

// ============ QR CODE SECURITY ENGINE ============

fn analyze_qr_risk(content: &str) -> (i32, Vec<String>, Vec<String>) {
    let mut score = 0;
    let mut categories = vec![];
    let mut explanations = vec![];
    let lower = content.to_lowercase();

    // Check if it's a URL
    if content.starts_with("http://") {
        score += 25;
        categories.push("insecure_url".into());
        explanations.push("QR contains HTTP (not HTTPS) URL (+25)".into());
    }

    if content.starts_with("https://") {
        // Analyze the URL
        let (url_score, url_cats, url_expl) = crate::routes::url_scanner::analyze_url_risk_public(content);
        score += url_score;
        categories.extend(url_cats);
        explanations.extend(url_expl);
    }

    // Check for UPI payment patterns
    if lower.contains("upi://") || lower.contains("upi:") {
        score += 10;
        categories.push("upi_payment".into());
        explanations.push("QR contains UPI payment link (+10)".into());
    }

    // Check for suspicious payment patterns
    if lower.contains("pay") && (lower.contains("now") || lower.contains("immediately")) {
        score += 15;
        categories.push("payment_urgency".into());
        explanations.push("Payment urgency detected in QR (+15)".into());
    }

    // Check for credential harvesting
    if lower.contains("login") || lower.contains("password") || lower.contains("verify") || lower.contains("account") {
        score += 30;
        categories.push("credential_harvesting".into());
        explanations.push("QR may lead to credential harvesting page (+30)".into());
    }

    // Check for crypto wallet addresses
    if lower.contains("bitcoin") || lower.contains("btc") || lower.contains("0x") || lower.contains("eth") {
        score += 25;
        categories.push("crypto_wallet".into());
        explanations.push("QR contains cryptocurrency wallet (+25)".into());
    }

    // Check for vCard (contact info theft)
    if lower.starts_with("begin:vcard") {
        score += 10;
        categories.push("vcard".into());
        explanations.push("QR contains contact card (vCard) (+10)".into());
    }

    // Check for WiFi credentials
    if lower.starts_with("wifi:") {
        score += 15;
        categories.push("wifi_credentials".into());
        explanations.push("QR contains WiFi credentials (+15)".into());
    }

    // Check for suspicious domain
    if !content.starts_with("http") && content.contains(".") && !content.contains(" ") {
        // Might be a bare domain
        let (domain_score, domain_cats, domain_expl) = crate::routes::url_scanner::analyze_url_risk_public(&format!("https://{}", content));
        if domain_score > 20 {
            score += domain_score / 2;
            categories.extend(domain_cats);
            explanations.extend(domain_expl);
        }
    }

    // Check for data: URI
    if lower.starts_with("data:") {
        score += 35;
        categories.push("data_uri".into());
        explanations.push("QR contains embedded data URI (+35)".into());
    }

    // Check for javascript: URI
    if lower.starts_with("javascript:") {
        score += 45;
        categories.push("javascript_uri".into());
        explanations.push("QR contains JavaScript URI — potential XSS (+45)".into());
    }

    // Check for file:// URI
    if lower.starts_with("file:") {
        score += 40;
        categories.push("file_uri".into());
        explanations.push("QR contains local file URI (+40)".into());
    }

    (score.min(100), categories, explanations)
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

// ============ ENDPOINTS ============

pub async fn scan_qr(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut image_data = Vec::new();

    while let Some(field) = multipart.next_field().await
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Multipart error: {}", e)))? {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" || name == "image" {
            image_data = field.bytes().await
                .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("File read error: {}", e)))?
                .to_vec();
        }
    }

    if image_data.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "No image uploaded"));
    }

    // Decode QR from image bytes
    let img = image::load_from_memory(&image_data)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid image: {}", e)))?;

    let img_luma = img.to_luma8();
    let mut img = rqrr::PreparedImage::prepare(img_luma);
    let grids = img.detect_grids();

    if grids.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "No QR code found in image"));
    }

    let mut results: Vec<Value> = Vec::new();

    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let (score, categories, explanations) = analyze_qr_risk(&content);
            let risk_level = get_risk_level(score);

            // Store scan
            let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
            let _ = sqlx::query(
                r#"INSERT INTO qr_scans (content, decoded_url, risk_score, is_suspicious, details, user_id)
                   VALUES ($1, $2, $3, $4, $5, $6)"#
            )
            .bind(&content)
            .bind(&content)
            .bind(score)
            .bind(score >= 40)
            .bind(json!({ "categories": categories, "explanations": explanations }))
            .bind(uid)
            .execute(&state.db)
            .await.ok();

            results.push(json!({
                "content": content,
                "risk_score": score,
                "risk_level": risk_level,
                "is_suspicious": score >= 40,
                "categories": categories,
                "explanation": explanations
            }));
        }
    }

    if results.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Could not decode QR code"));
    }

    Ok(ok(json!({
        "qr_codes_found": results.len(),
        "results": results
    })))
}

pub async fn analyze_qr_content(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AnalyzeQrRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_qr_risk(&req.content);
    let risk_level = get_risk_level(score);

    Ok(ok(json!({
        "content": req.content,
        "risk_score": score,
        "risk_level": risk_level,
        "is_suspicious": score >= 40,
        "categories": categories,
        "explanation": explanations,
        "recommendation": if score >= 60 {
            "🚫 Do NOT scan or follow this QR content. High risk of fraud or malware."
        } else if score >= 30 {
            "⚠️ Exercise caution. Verify the source before proceeding."
        } else {
            "✅ QR content appears safe."
        }
    })))
}

pub async fn check_payment_qr(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<PaymentQrRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let content = req.content.to_lowercase();
    let mut score = 0;
    let mut warnings: Vec<String> = Vec::new();

    // Extract UPI ID from content
    let upi_id = if let Some(pos) = content.find("upi://") {
        let after = &content[pos + 6..];
        if let Some(payee_pos) = after.find("pa=") {
            let after_pa = &after[payee_pos + 3..];
            after_pa.split('&').next().unwrap_or("").to_string()
        } else if let Some(pn_pos) = after.find("pn=") {
            let after_pn = &after[pn_pos + 3..];
            after_pn.split('&').next().unwrap_or("").to_string()
        } else {
            String::new()
        }
    } else if content.contains("@") {
        // Extract UPI ID from text
        let parts: Vec<&str> = content.split_whitespace().collect();
        parts.iter()
            .find(|p| p.contains('@') && p.contains('.'))
            .map(|p| p.to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };

    // Check UPI ID patterns
    if !upi_id.is_empty() {
        // Check for suspicious UPI ID patterns
        if upi_id.contains("ok") && upi_id.contains("@") && !upi_id.contains(".") {
            score += 15;
            warnings.push("UPI ID uses generic format (e.g., okxxx@okaxis) (+15)".into());
        }

        // Check expected payee
        if let Some(expected) = &req.expected_payee {
            if upi_id.to_lowercase() != expected.to_lowercase() {
                score += 40;
                warnings.push(format!("UPI ID '{}' doesn't match expected payee '{}' (+40)", upi_id, expected));
            }
        }

        // Check for recently created UPI IDs (heuristic: contains numbers that look like dates)
        if upi_id.chars().filter(|c| c.is_numeric()).count() > 5 {
            score += 10;
            warnings.push("UPI ID contains many numbers — could be recently created (+10)".into());
        }
    }

    // Check for amount manipulation patterns
    if content.contains("amount=") {
        if let Some(amount_pos) = content.find("amount=") {
            let after = &content[amount_pos + 7..];
            let amount_str: String = after.chars().take_while(|c| c.is_numeric() || *c == '.').collect();
            if let Ok(amount) = amount_str.parse::<f64>() {
                if amount > 100000.0 {
                    score += 20;
                    warnings.push(format!("Large amount: ₹{:.2} (+20)", amount));
                }
            }
        }
    }

    // Check for collect request patterns
    if content.contains("collect") || content.contains("pnreq") {
        score += 25;
        warnings.push("This is a payment COLLECT request — money will be DEBITED, not credited (+25)".into());
    }

    Ok(ok(json!({
        "upi_id": upi_id,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_suspicious": score >= 30,
        "warnings": warnings,
        "advice": if score >= 30 {
            "⚠️ Do NOT pay via this QR. Verify the payee name matches who you expect."
        } else {
            "✅ QR appears to be a standard payment QR. Always verify payee name before paying."
        }
    })))
}

pub async fn get_history(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let history = sqlx::query(
        r#"SELECT id, content, risk_score, is_suspicious, scanned_at
           FROM qr_scans WHERE user_id = $1 ORDER BY scanned_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "history": crate::utils::response::rows_to_json(&history) })))
}
