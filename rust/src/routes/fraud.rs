use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct AnalyzeRequest {
    pub message: String,
    pub channel: Option<String>, // sms, whatsapp, email, etc.
    pub sender: Option<String>,
}

#[derive(Deserialize)]
pub struct ClassifyRequest {
    pub text: String,
}

// ============ AI FRAUD DETECTION ENGINE ============

pub struct ScamPattern {
    pub keywords: &'static [&'static str],
    pub category: &'static str,
    pub weight: i32,
}

const SCAM_PATTERNS: &[ScamPattern] = &[
    ScamPattern { keywords: &["urgent", "immediately", "act now", "last chance", "expires today"], category: "urgency_pressure", weight: 15 },
    ScamPattern { keywords: &["winner", "won lottery", "prize", "congratulations you", "jackpot"], category: "lottery_scam", weight: 25 },
    ScamPattern { keywords: &["transfer money", "wire transfer", "gift card", "bitcoin", "crypto transfer", "upi payment"], category: "financial_fraud", weight: 20 },
    ScamPattern { keywords: &["verify account", "suspended account", "confirm password", "click link", "login credentials"], category: "phishing", weight: 25 },
    ScamPattern { keywords: &["arrest", "police", "CBI", "FBI", "digital arrest", "court order", "warrant"], category: "digital_arrest", weight: 30 },
    ScamPattern { keywords: &["job offer", "work from home", "earn daily", "guaranteed income", "no experience needed", "part time"], category: "fake_job", weight: 20 },
    ScamPattern { keywords: &["investment", "guaranteed return", "double your money", "risk free", "high yield", "profit"], category: "investment_scam", weight: 20 },
    ScamPattern { keywords: &["share otp", "tell me otp", "one time password", "verification code", "pin number"], category: "social_engineering", weight: 30 },
    ScamPattern { keywords: &["KYC update", "bank account blocked", "update kyc", "aadhaar update", "pan update"], category: "phishing", weight: 25 },
    ScamPattern { keywords: &["secret", "confidential", "do not tell", "keep this between us", "only you"], category: "social_engineering", weight: 20 },
    ScamPattern { keywords: &["package delivery", "customs fee", "delivery charge", "undelivered package"], category: "delivery_scam", weight: 20 },
    ScamPattern { keywords: &["romance", "love interest", "soulmate", "military deployed", "overseas"], category: "romance_scam", weight: 25 },
    ScamPattern { keywords: &["loan approved", "pre-approved", "no credit check", "instant loan"], category: "loan_scam", weight: 20 },
    ScamPattern { keywords: &["medical emergency", "hospital", "surgery needed", "need money urgently"], category: "emergency_scam", weight: 25 },
    ScamPattern { keywords: &["tax refund", "IRS", "income tax refund", "tax rebate"], category: "tax_scam", weight: 20 },
];

fn analyze_text(text: &str) -> (i32, Vec<String>, Vec<String>) {
    let lower = text.to_lowercase();
    let mut score: i32 = 0;
    let mut matched_categories: Vec<String> = Vec::new();
    let mut explanations: Vec<String> = Vec::new();

    for pattern in SCAM_PATTERNS {
        for &keyword in pattern.keywords {
            if lower.contains(keyword) {
                score += pattern.weight;
                if !matched_categories.contains(&pattern.category.to_string()) {
                    matched_categories.push(pattern.category.to_string());
                    explanations.push(format!("Matched '{}' in {} category (+{} points)", keyword, pattern.category, pattern.weight));
                }
                break; // Count each pattern only once
            }
        }
    }

    // Check for suspicious URLs
    if lower.contains("http://") || lower.contains("https://") || lower.contains("www.") {
        if lower.contains("bit.ly") || lower.contains("tinyurl") || lower.contains("t.co/") || lower.contains("goo.gl") {
            score += 15;
            explanations.push("Contains shortened URL which could redirect to malicious site (+15 points)".to_string());
        }
        if !lower.contains("https://") && lower.contains("http://") {
            score += 10;
            explanations.push("Uses insecure HTTP protocol (+10 points)".to_string());
        }
    }

    // Check for excessive capitalization
    let caps_ratio = text.chars().filter(|c| c.is_uppercase()).count() as f64 / text.len().max(1) as f64;
    if caps_ratio > 0.5 && text.len() > 10 {
        score += 10;
        explanations.push("Excessive use of capital letters (+10 points)".to_string());
    }

    // Check for excessive punctuation
    let bang_count = text.matches('!').count();
    if bang_count > 3 {
        score += 5;
        explanations.push("Excessive exclamation marks (+5 points)".to_string());
    }

    // Check for urgency words count
    let urgency_words = ["now", "immediately", "urgent", "hurry", "fast", "quick", "today", "tonight"];
    let urgency_count = urgency_words.iter().filter(|w| lower.contains(**w)).count();
    if urgency_count >= 3 {
        score += 15;
        explanations.push(format!("Multiple urgency indicators found: {} words (+15 points)", urgency_count));
    }

    (score.min(100), matched_categories, explanations)
}

fn get_classification(score: i32) -> &'static str {
    match score {
        0..=20 => "safe",
        21..=40 => "low_risk",
        41..=60 => "medium_risk",
        61..=80 => "high_risk",
        81..=100 => "critical",
        _ => "unknown",
    }
}

// ============ ENDPOINTS ============

pub async fn analyze_message(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let (score, categories, explanations) = analyze_text(&req.message);
    let classification = get_classification(score);
    let is_suspicious = score >= 40;

    // Store scan
    let _ = sqlx::query(
        r#"INSERT INTO fraud_scans (scan_type, input_text, risk_score, classification, is_suspicious, explanation, details, input_metadata, user_id)
           VALUES ('message', $1, $2, $3, $4, $5, $6, $7, $8)"#
    )
    .bind(&req.message)
    .bind(score)
    .bind(classification)
    .bind(is_suspicious)
    .bind(explanations.join("; "))
    .bind(json!({ "categories": categories, "channel": req.channel }))
    .bind(json!({ "sender": req.sender }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    // Store in scan_history
    let _ = sqlx::query(
        r#"INSERT INTO scan_history (scan_type, target, risk_score, result, user_id)
           VALUES ('fraud_detection', $1, $2, $3, $4)"#
    )
    .bind(&req.message[..req.message.len().min(500)])
    .bind(score)
    .bind(json!({ "classification": classification, "categories": categories }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "risk_score": score,
        "classification": classification,
        "is_suspicious": is_suspicious,
        "categories": categories,
        "explanation": explanations,
        "recommendation": if is_suspicious {
            "⚠️ This message shows multiple scam indicators. Do NOT click links, share personal info, or transfer money."
        } else {
            "✅ This message appears safe, but always stay vigilant."
        }
    })))
}

pub async fn classify_scam(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_text(&req.text);
    let classification = get_classification(score);

    Ok(ok(json!({
        "risk_score": score,
        "classification": classification,
        "scam_type": categories.first().map(|s| s.as_str()).unwrap_or("none"),
        "confidence": format!("{}%", (score as f64 / 100.0 * 100.0) as i32),
        "indicators": explanations
    })))
}

pub async fn detect_sms_scam(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_text(&req.message);

    // SMS-specific checks
    let mut sms_explanations = explanations.clone();
    let mut extra_score = 0;

    if req.message.contains("OTP") || req.message.contains("otp") {
        extra_score += 20;
        sms_explanations.push("SMS contains OTP request — never share OTP via SMS (+20)".to_string());
    }
    if req.message.len() < 100 && score > 30 {
        extra_score += 5;
        sms_explanations.push("Short SMS with suspicious content (+5)".to_string());
    }

    let final_score = (score + extra_score).min(100);
    let classification = get_classification(final_score);

    Ok(ok(json!({
        "type": "sms_scam_detection",
        "risk_score": final_score,
        "classification": classification,
        "is_suspicious": final_score >= 40,
        "categories": categories,
        "explanation": sms_explanations
    })))
}

pub async fn analyze_whatsapp(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_text(&req.message);

    let mut wa_explanations = explanations;
    let mut extra_score = 0;

    // WhatsApp-specific patterns
    if req.message.contains("forwarded many times") || req.message.contains("forwarded") {
        extra_score += 15;
        wa_explanations.push("Message appears to be mass-forwarded (+15)".to_string());
    }
    if req.sender.as_deref().unwrap_or("").ends_with("@s.whatsapp.net") == false 
        && req.sender.is_some() && !req.sender.as_deref().unwrap_or("").contains("+") {
        extra_score += 10;
        wa_explanations.push("Sender doesn't appear to be a phone number (+10)".to_string());
    }
    if req.message.contains("join group") || req.message.contains("click link") {
        extra_score += 15;
        wa_explanations.push("Contains group invite or link — potential phishing (+15)".to_string());
    }

    let final_score = (score + extra_score).min(100);
    let classification = get_classification(final_score);

    Ok(ok(json!({
        "type": "whatsapp_analysis",
        "risk_score": final_score,
        "classification": classification,
        "is_suspicious": final_score >= 40,
        "categories": categories,
        "explanation": wa_explanations
    })))
}

pub async fn detect_email_phishing(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_text(&req.message);

    let mut email_explanations = explanations;
    let mut extra_score = 0;

    let lower = req.message.to_lowercase();

    // Email-specific checks
    if lower.contains("dear customer") || lower.contains("dear user") || lower.contains("dear sir") {
        extra_score += 10;
        email_explanations.push("Generic greeting instead of personalized name (+10)".to_string());
    }
    if lower.contains("click here") || lower.contains("verify your") || lower.contains("confirm your") {
        extra_score += 15;
        email_explanations.push("Contains call-to-action for verification (+15)".to_string());
    }
    if lower.contains("attachment") {
        extra_score += 10;
        email_explanations.push("Mentions attachment — could contain malware (+10)".to_string());
    }
    if req.sender.is_some() {
        let sender = req.sender.as_deref().unwrap_or("");
        if sender.contains("noreply") || sender.contains("no-reply") {
            // Check if domain looks suspicious
            if !sender.contains("google") && !sender.contains("microsoft") && !sender.contains("apple") {
                extra_score += 5;
                email_explanations.push("Sender uses noreply with unknown domain (+5)".to_string());
            }
        }
    }

    let final_score = (score + extra_score).min(100);
    let classification = get_classification(final_score);

    Ok(ok(json!({
        "type": "email_phishing_detection",
        "risk_score": final_score,
        "classification": classification,
        "is_suspicious": final_score >= 40,
        "categories": categories,
        "explanation": email_explanations
    })))
}

pub async fn detect_fake_job(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, _, mut explanations) = analyze_text(&req.text);
    let lower = req.text.to_lowercase();
    let mut extra = 0;

    if lower.contains("pay") && lower.contains("fee") {
        extra += 25;
        explanations.push("Job requires payment — legitimate jobs don't ask for money (+25)".to_string());
    }
    if lower.contains("guaranteed") && lower.contains("income") {
        extra += 20;
        explanations.push("Guaranteed income claim (+20)".to_string());
    }
    if lower.contains("no interview") || lower.contains("immediate joining") {
        extra += 15;
        explanations.push("No interview / immediate joining — suspicious (+15)".to_string());
    }

    let final_score = (score + extra).min(100);
    Ok(ok(json!({
        "type": "fake_job_detection",
        "risk_score": final_score,
        "classification": get_classification(final_score),
        "is_suspicious": final_score >= 40,
        "explanation": explanations
    })))
}

pub async fn detect_investment_scam(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, _, mut explanations) = analyze_text(&req.text);
    let lower = req.text.to_lowercase();
    let mut extra = 0;

    if lower.contains("guaranteed") && (lower.contains("return") || lower.contains("profit")) {
        extra += 30;
        explanations.push("Guaranteed returns claimed — no investment is risk-free (+30)".to_string());
    }
    if lower.contains("double") && lower.contains("money") {
        extra += 25;
        explanations.push("Promises to double money (+25)".to_string());
    }
    if lower.contains("limited") && lower.contains("spots") {
        extra += 15;
        explanations.push("Limited spots urgency tactic (+15)".to_string());
    }

    let final_score = (score + extra).min(100);
    Ok(ok(json!({
        "type": "investment_scam_detection",
        "risk_score": final_score,
        "classification": get_classification(final_score),
        "is_suspicious": final_score >= 40,
        "explanation": explanations
    })))
}

pub async fn detect_lottery_scam(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, _, mut explanations) = analyze_text(&req.text);
    let lower = req.text.to_lowercase();
    let mut extra = 0;

    if lower.contains("you have won") || lower.contains("you've won") {
        extra += 30;
        explanations.push("Claims you won a lottery you never entered (+30)".to_string());
    }
    if lower.contains("claim your prize") {
        extra += 25;
        explanations.push("Urgency to claim prize — classic scam (+25)".to_string());
    }
    if lower.contains("registration fee") || lower.contains("processing fee") {
        extra += 35;
        explanations.push("Requires payment to claim prize — definite scam (+35)".to_string());
    }

    let final_score = (score + extra).min(100);
    Ok(ok(json!({
        "type": "lottery_scam_detection",
        "risk_score": final_score,
        "classification": get_classification(final_score),
        "is_suspicious": final_score >= 40,
        "explanation": explanations
    })))
}

pub async fn detect_digital_arrest(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, _, mut explanations) = analyze_text(&req.text);
    let lower = req.text.to_lowercase();
    let mut extra = 0;

    if lower.contains("digital arrest") || lower.contains("under arrest") {
        extra += 40;
        explanations.push("Digital arrest threat detected (+40)".to_string());
    }
    if lower.contains("police") && (lower.contains("video call") || lower.contains("video recording")) {
        extra += 35;
        explanations.push("Fake police video call pattern (+35)".to_string());
    }
    if lower.contains("CBI") || lower.contains("FBI") || lower.contains("enforcement directorate") {
        extra += 30;
        explanations.push("Claims to be law enforcement agency (+30)".to_string());
    }
    if lower.contains("do not tell anyone") || lower.contains("keep it secret") {
        extra += 25;
        explanations.push("Requests secrecy — hallmark of digital arrest scams (+25)".to_string());
    }

    let final_score = (score + extra).min(100);
    Ok(ok(json!({
        "type": "digital_arrest_detection",
        "risk_score": final_score,
        "classification": get_classification(final_score),
        "is_suspicious": final_score >= 40,
        "explanation": explanations,
        "advice": "📞 If someone claims to be police/CBI and threatens arrest over a call, HANG UP immediately and call 1930 (Cyber Crime Helpline) or 112 (Emergency)."
    })))
}

pub async fn detect_social_engineering(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ClassifyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, _, mut explanations) = analyze_text(&req.text);
    let lower = req.text.to_lowercase();
    let mut extra = 0;

    if lower.contains("otp") && (lower.contains("share") || lower.contains("tell") || lower.contains("send")) {
        extra += 35;
        explanations.push("Requests OTP sharing — never share OTP (+35)".to_string());
    }
    if lower.contains("password") && (lower.contains("share") || lower.contains("send") || lower.contains("tell")) {
        extra += 35;
        explanations.push("Requests password — never share password (+35)".to_string());
    }
    if lower.contains("your manager") || lower.contains("your boss") || lower.contains("CEO") {
        extra += 20;
        explanations.push("Authority impersonation (+20)".to_string());
    }
    if lower.contains("don't tell") || lower.contains("keep quiet") || lower.contains("between us") {
        extra += 20;
        explanations.push("Requests secrecy (+20)".to_string());
    }

    let final_score = (score + extra).min(100);
    Ok(ok(json!({
        "type": "social_engineering_detection",
        "risk_score": final_score,
        "classification": get_classification(final_score),
        "is_suspicious": final_score >= 40,
        "explanation": explanations
    })))
}

pub async fn get_scan_history(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let history = sqlx::query(
        r#"SELECT id, scan_type, target, risk_score, created_at
           FROM scan_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "history": crate::utils::response::rows_to_json(&history) })))
}
