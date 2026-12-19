use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::ok;
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct AnalyzeRequest {
    pub text: String,
    pub channel: Option<String>,
}

#[derive(Deserialize)]
pub struct AuthorityRequest {
    pub claimed_agency: String,
    pub message: String,
}

#[derive(Deserialize)]
pub struct NoticeRequest {
    pub notice_text: String,
}

#[derive(Deserialize)]
pub struct CallRequest {
    pub call_transcript: String,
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

pub async fn analyze_message(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = req.text.to_lowercase();
    let mut score: i32 = 0;
    let mut indicators: Vec<String> = Vec::new();

    // Digital arrest specific patterns
    if text.contains("digital arrest") {
        score += 50;
        indicators.push("Uses 'digital arrest' term — this is NEVER a real police action (+50)".into());
    }

    if text.contains("arrest") && (text.contains("warrant") || text.contains("police")) {
        score += 40;
        indicators.push("Threatens arrest via message (+40)".into());
    }

    if text.contains("CBI") || text.contains("C.B.I") || text.contains("central bureau") {
        score += 35;
        indicators.push("Claims to be CBI — CBI doesn't make arrests via phone/text (+35)".into());
    }

    if text.contains("FBI") || text.contains("enforcement directorate") || text.contains("ED ") {
        score += 35;
        indicators.push("Claims to be federal law enforcement (+35)".into());
    }

    if text.contains("video call") && (text.contains("police") || text.contains("judge") || text.contains("court")) {
        score += 45;
        indicators.push("Claims police/judge on video call — common digital arrest tactic (+45)".into());
    }

    if text.contains("do not tell") || text.contains("keep it secret") || text.contains("don't tell anyone") {
        score += 30;
        indicators.push("Requests secrecy to prevent you from seeking help (+30)".into());
    }

    if text.contains("transfer money") || text.contains("pay") && text.contains("bail") {
        score += 40;
        indicators.push("Demands money transfer — police never ask for money via message (+40)".into());
    }

    if text.contains("blocked") && (text.contains("account") || text.contains("bank")) {
        score += 20;
        indicators.push("Claims bank account blocked (+20)".into());
    }

    if text.contains("passport") && (text.contains("blocked") || text.contains("suspended")) {
        score += 25;
        indicators.push("Threatens passport action (+25)".into());
    }

    if text.contains("your face") && (text.contains("used") || text.contains("criminal")) {
        score += 35;
        indicators.push("Claims your identity/face was used in crime (+35)".into());
    }

    if text.contains("FIR") || text.contains("first information report") {
        score += 20;
        indicators.push("Mentions FIR — verify independently (+20)".into());
    }

    if text.contains("court order") || text.contains("judge") && text.contains("order") {
        score += 25;
        indicators.push("Claims court order — courts don't send orders via WhatsApp (+25)".into());
    }

    // Store check
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO digital_arrest_checks (input_text, check_type, risk_score, is_scam, details, user_id)
           VALUES ($1, 'message_analysis', $2, $3, $4, $5)"#
    )
    .bind(&req.text)
    .bind(score.min(100))
    .bind(score >= 40)
    .bind(json!({ "indicators": indicators }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_scam": score >= 40,
        "indicators": indicators,
        "explanation": if score >= 40 {
            "🚨 This shows strong indicators of a DIGITAL ARREST SCAM. Real police/CBI NEVER arrest anyone over phone, video call, or WhatsApp. They come in person with proper legal documents."
        } else {
            "Some suspicious elements found. Always verify independently."
        },
        "emergency_contacts": {
            "cyber_crime_helpline": "1930",
            "national_emergency": "112",
            "women_helpline": "1091",
            "police": "100",
            "cybercrime_portal": "https://cybercrime.gov.in"
        }
    })))
}

pub async fn check_fake_authority(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AuthorityRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let agency = req.claimed_agency.to_lowercase();
    let message = req.message.to_lowercase();
    let mut score = 0;
    let mut warnings: Vec<String> = Vec::new();

    // Check claimed agencies
    let real_agencies = ["police", "CBI", "FBI", "ED", "enforcement directorate", "NIA", "income tax", "RBI", "SEBI"];
    let is_real_agency = real_agencies.iter().any(|a| agency.contains(&a.to_lowercase()));

    if is_real_agency {
        score += 30;
        warnings.push(format!("Claimed agency '{}' is real but this is how they CONTACT you — they never arrest digitally (+30)", req.claimed_agency));

        // Check for digital contact patterns
        if message.contains("video call") {
            score += 30;
            warnings.push("Claims to contact via video call (+30)".into());
        }
        if message.contains("whatsapp") || message.contains("telegram") {
            score += 25;
            warnings.push("Uses messaging app for official communication (+25)".into());
        }
        if message.contains("transfer") || message.contains("pay") {
            score += 35;
            warnings.push("Demands money transfer — NO government agency does this (+35)".into());
        }
        if message.contains("don't tell") || message.contains("keep secret") {
            score += 30;
            warnings.push("Requests secrecy (+30)".into());
        }
    } else {
        score += 15;
        warnings.push(format!("Unknown/invalid agency '{}' (+15)", req.claimed_agency));
    }

    Ok(ok(json!({
        "claimed_agency": req.claimed_agency,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_fake": score >= 40,
        "warnings": warnings,
        "fact_check": "Real agencies like CBI, ED, NIA work through formal legal processes. They NEVER make arrests via video calls, WhatsApp, or demand money transfers."
    })))
}

pub async fn check_fake_notice(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<NoticeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = req.notice_text.to_lowercase();
    let mut score = 0;
    let mut indicators: Vec<String> = Vec::new();

    // Check for fake government notice patterns
    if text.contains("government") || text.contains("ministry") || text.contains("department") {
        score += 15;
        indicators.push("Claims to be government notice (+15)".into());
    }

    if text.contains("arrest") || text.contains("warrant") {
        score += 35;
        indicators.push("Contains arrest/warrant language (+35)".into());
    }

    if text.contains("fine") || text.contains("penalty") && text.contains("pay") {
        score += 25;
        indicators.push("Demands fine/penalty payment (+25)".into());
    }

    if text.contains("deadline") || text.contains("within") && text.contains("hours") {
        score += 20;
        indicators.push("Artificial deadline pressure (+20)".into());
    }

    if text.contains("digital") && text.contains("arrest") {
        score += 45;
        indicators.push("'Digital arrest' in official notice — this concept doesn't exist in law (+45)".into());
    }

    // Check for missing official elements
    if !text.contains("file number") && !text.contains("case number") && !text.contains("reference") {
        score += 15;
        indicators.push("No case/file number (+15)".into());
    }

    if !text.contains("signature") && !text.contains("seal") && !text.contains("stamp") {
        score += 10;
        indicators.push("No signature or official seal (+10)".into());
    }

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_fake": score >= 40,
        "indicators": indicators,
        "advice": "Government notices come via registered post, official gazette, or in-person service. Never via WhatsApp/email/Telegram."
    })))
}

pub async fn analyze_suspicious_call(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<CallRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let text = req.call_transcript.to_lowercase();
    let mut score = 0;
    let mut indicators: Vec<String> = Vec::new();

    // Digital arrest call patterns
    if text.contains("your face") && text.contains("used") {
        score += 45;
        indicators.push("Claims your face was used in crime (+45)".into());
    }

    if text.contains("CBI") || text.contains("police") || text.contains("FBI") {
        score += 30;
        indicators.push("Caller claims to be law enforcement (+30)".into());
    }

    if text.contains("video call") || text.contains("show your face") {
        score += 40;
        indicators.push("Forces video call — common in digital arrest scams (+40)".into());
    }

    if text.contains("don't tell") || text.contains("keep quiet") || text.contains("between us") {
        score += 35;
        indicators.push("Requests secrecy to prevent verification (+35)".into());
    }

    if text.contains("transfer") || text.contains("pay") || text.contains("money") {
        score += 40;
        indicators.push("Demands money during call (+40)".into());
    }

    if text.contains("blocked") && (text.contains("account") || text.contains("bank")) {
        score += 25;
        indicators.push("Claims accounts blocked (+25)".into());
    }

    if text.contains("court") && text.contains("judge") {
        score += 30;
        indicators.push("Claims judge/court involvement on phone (+30)".into());
    }

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "is_scam": score >= 40,
        "indicators": indicators,
        "advice": if score >= 40 {
            "🚨 HANG UP IMMEDIATELY. Call 1930 (Cyber Crime) or 112 (Emergency). Real police will never threaten you over a call."
        } else {
            "If in doubt, hang up and call the official number to verify."
        }
    })))
}
