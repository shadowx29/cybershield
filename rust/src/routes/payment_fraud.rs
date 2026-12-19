use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::ok;
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct PaymentAnalyzeRequest {
    pub payment_text: String,
    pub amount: Option<f64>,
    pub upi_id: Option<String>,
    pub screenshot_text: Option<String>,
}

#[derive(Deserialize)]
pub struct UpiCheckRequest {
    pub upi_id: String,
}

#[derive(Deserialize)]
pub struct ScreenshotRequest {
    pub text_content: String,
}

#[derive(Deserialize)]
pub struct CollectRequest {
    pub content: String,
}

#[derive(Deserialize)]
pub struct ReportSuspiciousRequest {
    pub upi_id: String,
    pub reason: String,
    pub description: Option<String>,
}

// ============ PAYMENT FRAUD DETECTION ENGINE ============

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

pub async fn analyze_payment(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PaymentAnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut score: i32 = 0;
    let mut warnings: Vec<String> = Vec::new();
    let text = req.payment_text.to_lowercase();

    // Check for fake payment confirmation patterns
    if text.contains("payment successful") || text.contains("payment received") || text.contains("transaction successful") {
        score += 20;
        warnings.push("Claims payment success — verify in your bank app (+20)".into());
    }

    // Check for urgency
    if text.contains("urgent") || text.contains("immediately") || text.contains("now") || text.contains("hurry") {
        score += 15;
        warnings.push("Payment urgency detected (+15)".into());
    }

    // Check for UPI ID mismatch
    if let Some(upi) = &req.upi_id {
        if upi.len() < 10 || !upi.contains('@') {
            score += 20;
            warnings.push("Invalid UPI ID format (+20)".into());
        }
        if upi.contains("ok") && !upi.contains(".") {
            score += 15;
            warnings.push("Generic UPI ID (e.g., okxxx@okaxis) — common in scams (+15)".into());
        }
    }

    // Check for amount anomalies
    if let Some(amount) = req.amount {
        if amount <= 0.0 {
            score += 25;
            warnings.push("Invalid amount (+25)".into());
        }
        if amount > 100000.0 {
            score += 15;
            warnings.push("Unusually large amount (+15)".into());
        }
        // Check for suspicious amount patterns (e.g., 1, 10, 100 — common in testing/scams)
        if amount <= 10.0 {
            score += 10;
            warnings.push("Very small amount — could be testing (+10)".into());
        }
    }

    // Check screenshot text for fake payment patterns
    if let Some(screenshot) = &req.screenshot_text {
        let sc_lower = screenshot.to_lowercase();

        // Fake payment screenshot indicators
        if sc_lower.contains("payment") && sc_lower.contains("success") {
            // Check for missing typical bank app elements
            if !sc_lower.contains("transaction id") && !sc_lower.contains("utr") && !sc_lower.contains("reference") {
                score += 25;
                warnings.push("Payment confirmation without transaction ID — likely fake (+25)".into());
            }
            if !sc_lower.contains("balance") {
                score += 10;
                warnings.push("No balance shown — unusual for real payment apps (+10)".into());
            }
        }

        // Check for edited/suspicious text patterns
        if sc_lower.contains("screenshot") && sc_lower.contains("edit") {
            score += 30;
            warnings.push("References screenshot editing (+30)".into());
        }
    }

    // Check for collect request
    if text.contains("collect") || text.contains("request money") || text.contains("payment request") {
        score += 30;
        warnings.push("This is a COLLECT REQUEST — money will be debited from YOUR account (+30)".into());
    }

    let final_score = score.min(100);

    // Store check
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO payment_checks (check_type, upi_id, amount, risk_score, is_suspicious, details, user_id)
           VALUES ('payment_analysis', $1, $2, $3, $4, $5, $6)"#
    )
    .bind(req.upi_id.as_deref().unwrap_or(""))
    .bind(req.amount)
    .bind(final_score)
    .bind(final_score >= 30)
    .bind(json!({ "warnings": warnings }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "risk_score": final_score,
        "risk_level": get_risk_level(final_score),
        "is_suspicious": final_score >= 30,
        "warnings": warnings,
        "recommendation": if final_score >= 50 {
            "🚫 Do NOT proceed with this payment. Multiple fraud indicators detected."
        } else if final_score >= 30 {
            "⚠️ Verify carefully before paying. Check payee name in your UPI app."
        } else {
            "✅ Payment appears normal. Always verify payee before paying."
        }
    })))
}

pub async fn check_upi_id(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<UpiCheckRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let upi = req.upi_id.to_lowercase();
    let mut score = 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut info: Vec<String> = Vec::new();

    // Validate UPI format: name@bank
    if !upi.contains('@') {
        score += 40;
        warnings.push("Invalid UPI ID format — must contain @ (+40)".into());
    } else {
        let parts: Vec<&str> = upi.split('@').collect();
        if parts.len() != 2 {
            score += 30;
            warnings.push("Invalid UPI ID structure (+30)".into());
        } else {
            let handle = parts[0];
            let bank = parts[1];

            info.push(format!("Handle: {}", handle));
            info.push(format!("Bank/Provider: {}", bank));

            // Check for suspicious bank handles
            let suspicious_banks = ["okaxis", "okicici", "oksbi", "okhdfc", "okpaytm", "ybl", "ibl"];
            if suspicious_banks.contains(&bank) && handle.starts_with("ok") {
                score += 15;
                warnings.push("Generic 'ok' prefixed handle — commonly used in scams (+15)".into());
            }

            // Check for suspicious handle patterns
            if handle.chars().filter(|c| c.is_numeric()).count() > 5 {
                score += 15;
                warnings.push("Handle contains many numbers (+15)".into());
            }

            if handle.contains("win") || handle.contains("prize") || handle.contains("lottery") || handle.contains("gift") {
                score += 40;
                warnings.push("Handle contains scam-related words (+40)".into());
            }

            if handle.contains("test") || handle.contains("demo") {
                score += 20;
                warnings.push("Handle appears to be test/demo (+20)".into());
            }

            // Check bank validity
            let valid_banks = ["ybl", "ibl", "oksbi", "okaxis", "okicici", "okhdfc", "pnb", "bob", "sbi", "icici", "hdfc", "axis", "kotak", "yes", "idbi", "canara", "union", "unionbank", "paytm", "phonepe", "googlepay", "amazonpay", "truecaller"];
            if !valid_banks.contains(&bank) {
                score += 20;
                warnings.push(format!("Unknown bank handle '{}' (+20)", bank));
            }
        }
    }

    Ok(ok(json!({
        "upi_id": req.upi_id,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_suspicious": score >= 30,
        "info": info,
        "warnings": warnings
    })))
}

pub async fn detect_fake_screenshot(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ScreenshotRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = &req.text_content;
    let lower = text.to_lowercase();
    let mut score = 0;
    let mut indicators: Vec<String> = Vec::new();

    // Check for payment confirmation without transaction details
    if lower.contains("success") || lower.contains("completed") || lower.contains("paid") {
        if !lower.contains("transaction") && !lower.contains("utr") && !lower.contains("reference") && !lower.contains("txn") {
            score += 30;
            indicators.push("Payment confirmation without transaction ID (+30)".into());
        }
        if !lower.contains("balance") && !lower.contains("account") {
            score += 15;
            indicators.push("No account/balance details (+15)".into());
        }
        if !lower.contains("date") && !lower.contains("time") {
            score += 10;
            indicators.push("No date/time shown (+10)".into());
        }
    }

    // Check for common fake screenshot patterns
    if lower.contains("edited") || lower.contains("photoshop") || lower.contains("screenshot") {
        score += 35;
        indicators.push("References editing or screenshot manipulation (+35)".into());
    }

    // Check for inconsistent formatting
    let has_amount = lower.contains("₹") || lower.contains("rs") || lower.contains("inr");
    if lower.contains("paid") && !has_amount {
        score += 20;
        indicators.push("Payment without amount (+20)".into());
    }

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_fake": score >= 40,
        "indicators": indicators,
        "recommendation": if score >= 40 {
            "🚫 This screenshot shows signs of being fake. Do NOT trust it as payment proof."
        } else {
            "✅ Screenshot appears normal. Always verify payments in your bank app directly."
        }
    })))
}

pub async fn analyze_collect_request(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<CollectRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let content = req.content.to_lowercase();
    let mut score = 0;
    let mut warnings: Vec<String> = Vec::new();

    // Detect collect request patterns
    if content.contains("collect") || content.contains("request") || content.contains("pay now") {
        score += 25;
        warnings.push("Payment collect/request detected (+25)".into());
    }

    if content.contains("approve") || content.contains("accept") || content.contains("confirm") {
        score += 20;
        warnings.push("Approval/confirmation request (+20)".into());
    }

    if content.contains("your account") || content.contains("debit") || content.contains("will be debited") {
        score += 30;
        warnings.push("Mentions account debit — YOUR money will be taken (+30)".into());
    }

    if content.contains("urgent") || content.contains("immediately") || content.contains("now") {
        score += 15;
        warnings.push("Urgency tactic (+15)".into());
    }

    if content.contains("upi") && content.contains("id") {
        score += 10;
        warnings.push("Contains UPI details (+10)".into());
    }

    Ok(ok(json!({
        "type": "collect_request_analysis",
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_suspicious": score >= 30,
        "warnings": warnings,
        "explanation": "A UPI collect request asks YOU to pay. If you didn't initiate this, it's likely a scam.",
        "advice": "🚫 Do NOT approve collect requests you didn't initiate. Always check the payee name and amount."
    })))
}

pub async fn report_suspicious(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ReportSuspiciousRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    // Store the report
    let _ = sqlx::query(
        r#"INSERT INTO payment_checks (user_id, check_type, upi_id, risk_score, is_suspicious, details)
           VALUES ($1, 'suspicious_report', $2, 100, TRUE, $3)"#
    )
    .bind(uid)
    .bind(&req.upi_id)
    .bind(json!({ "reason": req.reason, "description": req.description }))
    .execute(&state.db)
    .await;

    // Also add to threat intelligence
    let _ = sqlx::query(
        r#"INSERT INTO threat_intel_entries (entry_type, value, threat_level, source, metadata)
           VALUES ('upi_id', $1, 'high', 'user_report', $2)
           ON CONFLICT (entry_type, value) DO UPDATE SET last_seen = NOW(), metadata = $2"#,
    )
    .bind(&req.upi_id)
    .bind(json!({ "reason": req.reason, "reported_by": uid }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Suspicious UPI ID reported successfully",
        "upi_id": req.upi_id,
        "report_id": uuid::Uuid::new_v4().to_string(),
        "note": "This UPI ID has been added to our threat database to protect other users."
    })))
}
