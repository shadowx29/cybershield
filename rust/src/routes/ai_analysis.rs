use axum::{
    extract::State,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct OcrRequest {
    pub image_base64: String,
}

#[derive(Deserialize)]
pub struct ScreenshotAnalysisRequest {
    pub text_content: String,
    pub image_metadata: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub struct VoiceAnalysisRequest {
    pub transcript: String,
    pub language: Option<String>,
    pub duration_secs: Option<f64>,
}

#[derive(Deserialize)]
pub struct MultilingualRequest {
    pub text: String,
    pub detected_language: Option<String>,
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

pub async fn analyze_screenshot(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ScreenshotAnalysisRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = req.text_content.to_lowercase();
    let mut score: i32 = 0;
    let mut indicators: Vec<String> = Vec::new();
    let mut scam_type = "none";

    // Banking fraud patterns
    if text.contains("balance") || text.contains("account") || text.contains("debit") || text.contains("credit") {
        if text.contains("rs.") || text.contains("₹") || text.contains("inr") {
            // This looks like a banking screenshot
            if text.contains("payment successful") || text.contains("credited") {
                // Check for fake payment indicators
                if !text.contains("transaction id") && !text.contains("utr") && !text.contains("ref") {
                    score += 35;
                    indicators.push("Payment screenshot without transaction ID (+35)".into());
                    scam_type = "fake_payment";
                }
            }
        }
    }

    // Fake SMS patterns
    if text.contains("won") || text.contains("prize") || text.contains("lottery") {
        score += 35;
        indicators.push("Contains lottery/prize claims (+35)".into());
        scam_type = "lottery_scam";
    }

    if text.contains("verify") || text.contains("update") || text.contains("confirm") && text.contains("account") {
        score += 25;
        indicators.push("Account verification claim (+25)".into());
        if scam_type == "none" { scam_type = "phishing"; }
    }

    if text.contains("otp") || text.contains("one time password") {
        score += 40;
        indicators.push("Contains OTP-related content (+40)".into());
        scam_type = "otp_fraud";
    }

    if text.contains("blocked") || text.contains("suspended") && text.contains("account") {
        score += 30;
        indicators.push("Account blocked/suspended claim (+30)".into());
        if scam_type == "none" { scam_type = "account_fraud"; }
    }

    // Check image metadata for editing indicators
    if let Some(metadata) = &req.image_metadata {
        if let Some(software) = metadata["software"].as_str() {
            if software.to_lowercase().contains("photoshop") || software.to_lowercase().contains("gimp") {
                score += 30;
                indicators.push(format!("Image edited with {} (+30)", software));
            }
        }
        if let Some(created) = metadata["created"].as_str() {
            if let Some(modified) = metadata["modified"].as_str() {
                if created != modified {
                    score += 15;
                    indicators.push("Image creation and modification times differ — possible edit (+15)".into());
                }
            }
        }
    }

    // Store analysis
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO fraud_scans (scan_type, input_text, risk_score, classification, is_suspicious, explanation, details, user_id)
           VALUES ('screenshot_analysis', $1, $2, $3, $4, $5, $6, $7)"#
    )
    .bind(&req.text_content[..req.text_content.len().min(1000)])
    .bind(score.min(100))
    .bind(scam_type)
    .bind(score >= 40)
    .bind(indicators.join("; "))
    .bind(json!({ "indicators": indicators }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "scam_type": scam_type,
        "is_suspicious": score >= 40,
        "indicators": indicators,
        "recommendation": if score >= 40 {
            "🚫 This screenshot shows signs of being manipulated or fraudulent. Do NOT trust it."
        } else {
            "✅ Screenshot appears normal. Always verify in your banking app directly."
        }
    })))
}

pub async fn extract_text(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<OcrRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    use base64::Engine;
    let image_data = base64::engine::general_purpose::STANDARD
        .decode(&req.image_base64)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid base64: {}", e)))?;

    let img = image::load_from_memory(&image_data)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid image: {}", e)))?;

    // Basic image analysis
    let width = img.width();
    let height = img.height();

    // For OCR, we'd integrate tesseract or a cloud OCR service
    // For now, provide image metadata and basic analysis
    Ok(ok(json!({
        "image": {
            "width": width,
            "height": height,
            "format": img.color().channel_count(),
            "size_bytes": image_data.len()
        },
        "ocr_result": {
            "text": "",
            "confidence": 0,
            "note": "Full OCR requires tesseract-ocr integration. Install tesseract-ocr for text extraction."
        },
        "analysis": {
            "note": "Image processed for analysis. For full OCR, integrate Tesseract or cloud OCR API."
        }
    })))
}

pub async fn analyze_voice(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<VoiceAnalysisRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let transcript = req.transcript.to_lowercase();
    let mut score: i32 = 0;
    let mut indicators: Vec<String> = Vec::new();
    let mut scam_type = "none";

    // Voice scam patterns (phone-based scams)
    if transcript.contains("arrest") || transcript.contains("police") || transcript.contains("CBI") {
        score += 45;
        indicators.push("Digital arrest/law enforcement threat (+45)".into());
        scam_type = "digital_arrest";
    }

    if transcript.contains("otp") || transcript.contains("one time password") || transcript.contains("verification code") {
        score += 45;
        indicators.push("Requests OTP over voice — NEVER share OTP (+45)".into());
        if scam_type == "none" { scam_type = "otp_fraud"; }
    }

    if transcript.contains("transfer") || transcript.contains("wire") || transcript.contains("send money") {
        score += 35;
        indicators.push("Requests money transfer (+35)".into());
        if scam_type == "none" { scam_type = "financial_fraud"; }
    }

    if transcript.contains("bank") && (transcript.contains("blocked") || transcript.contains("suspended")) {
        score += 30;
        indicators.push("Claims bank account blocked (+30)".into());
        if scam_type == "none" { scam_type = "banking_fraud"; }
    }

    if transcript.contains("winner") || transcript.contains("prize") || transcript.contains("lottery") {
        score += 35;
        indicators.push("Lottery/prize scam (+35)".into());
        if scam_type == "none" { scam_type = "lottery_scam"; }
    }

    if transcript.contains("investment") && (transcript.contains("guaranteed") || transcript.contains("double")) {
        score += 30;
        indicators.push("Investment scam (+30)".into());
        if scam_type == "none" { scam_type = "investment_scam"; }
    }

    if transcript.contains("grandson") || transcript.contains("granddaughter") || transcript.contains("relative") && transcript.contains("emergency") {
        score += 40;
        indicators.push("Family emergency impersonation (+40)".into());
        if scam_type == "none" { scam_type = "impersonation_scam"; }
    }

    if transcript.contains("don't tell") || transcript.contains("keep it secret") || transcript.contains("between us") {
        score += 30;
        indicators.push("Requests secrecy (+30)".into());
    }

    // Check for urgency
    let urgency_count = ["immediately", "urgent", "now", "hurry", "fast", "today"].iter()
        .filter(|u| transcript.contains(**u)).count();
    if urgency_count >= 3 {
        score += 20;
        indicators.push(format!("Multiple urgency indicators: {} (+20)", urgency_count));
    }

    // Store analysis
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO fraud_scans (scan_type, input_text, risk_score, classification, is_suspicious, explanation, details, input_metadata, user_id)
           VALUES ('voice_analysis', $1, $2, $3, $4, $5, $6, $7, $8)"#
    )
    .bind(&req.transcript[..req.transcript.len().min(1000)])
    .bind(score.min(100))
    .bind(scam_type)
    .bind(score >= 40)
    .bind(indicators.join("; "))
    .bind(json!({ "indicators": indicators }))
    .bind(json!({ "language": req.language, "duration": req.duration_secs }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "scam_type": scam_type,
        "is_suspicious": score >= 40,
        "indicators": indicators,
        "language": req.language,
        "recommendation": if score >= 40 {
            "🚨 This voice transcript shows strong scam indicators. HANG UP and verify independently."
        } else {
            "✅ Transcript appears normal. Always verify caller identity."
        }
    })))
}

pub async fn multilingual_check(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<MultilingualRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = req.text.to_lowercase();
    let mut score = 0;
    let mut indicators: Vec<String> = Vec::new();

    // Common scam patterns across languages
    // Hindi/English mixed scams
    if text.contains("jeet") || text.contains("jeeta") || text.contains("inam") {
        score += 30;
        indicators.push("Hindi prize/win pattern (+30)".into());
    }
    if text.contains("turant") || text.contains("abhi") || text.contains("jaldi") {
        score += 15;
        indicators.push("Hindi urgency pattern (+15)".into());
    }

    // Spanish
    if text.contains("ganador") || text.contains("premio") || text.contains("loteria") {
        score += 30;
        indicators.push("Spanish lottery pattern (+30)".into());
    }

    // Arabic
    if text.contains("رابح") || text.contains("جائزة") {
        score += 30;
        indicators.push("Arabic prize pattern (+30)".into());
    }

    // Universal patterns (work across languages)
    if text.contains("otp") || text.contains("pin") {
        score += 40;
        indicators.push("OTP/PIN request (universal) (+40)".into());
    }
    if text.contains("bitcoin") || text.contains("crypto") || text.contains("usdt") {
        score += 25;
        indicators.push("Cryptocurrency payment request (+25)".into());
    }
    if text.contains("western union") || text.contains("moneygram") {
        score += 30;
        indicators.push("Money transfer service request (+30)".into());
    }

    // Check for romanized Hindi scam patterns (common in India)
    if text.contains("jeeto") || text.contains("btaaye") || text.contains("batao") && text.contains("otp") {
        score += 35;
        indicators.push("Romanized Hindi OTP request (+35)".into());
    }

    Ok(ok(json!({
        "detected_language": req.detected_language,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_suspicious": score >= 40,
        "indicators": indicators,
        "multilingual_note": "Scam patterns detected across multiple languages. Scammers often use native language to build trust."
    })))
}
