use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct ReportIncidentRequest {
    pub title: String,
    pub description: String,
    pub report_type: String, // fraud, phishing, malware, identity_theft, financial, other
    pub severity: Option<String>,
    pub evidence_urls: Option<Vec<String>>,
    pub details: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub struct UploadEvidenceRequest {
    pub report_id: String,
    pub filename: String,
    pub file_data_base64: String,
    pub description: Option<String>,
}

#[derive(Deserialize)]
pub struct ReportWebsiteRequest {
    pub url: String,
    pub reason: String,
    pub category: Option<String>,
}

#[derive(Deserialize)]
pub struct ReportFinancialRequest {
    pub fraud_type: String,
    pub amount: Option<f64>,
    pub upi_id: Option<String>,
    pub bank_name: Option<String>,
    pub transaction_ref: Option<String>,
    pub description: String,
}

#[derive(Deserialize)]
pub struct UpdateStatusRequest {
    pub status: String,
    pub notes: Option<String>,
}

pub async fn report_incident(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ReportIncidentRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let report_id = uuid::Uuid::new_v4();

    let result = sqlx::query(
        r#"INSERT INTO reports (id, user_id, report_type, title, description, evidence_urls, priority, details)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, report_type, title, status, priority, created_at"#,
    )
    .bind(report_id)
    .bind(uid)
    .bind(&req.report_type)
    .bind(&req.title)
    .bind(&req.description)
    .bind(
        req.evidence_urls
            .as_deref()
            .map(|v| v.iter().map(|s| s.as_str()).collect::<Vec<_>>())
            .unwrap_or_default(),
    )
    .bind(req.severity.as_deref().unwrap_or("medium"))
    .bind(&req.details)
    .fetch_one(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;
    let result_json = crate::utils::response::row_to_json(&result);

    // Add to timeline
    let _ = sqlx::query(
        r#"INSERT INTO incident_timeline (incident_id, user_id, event_type, description, metadata)
           VALUES ($1, $2, 'report_created', $3, $4)"#
    )
    .bind(report_id.to_string())
    .bind(uid)
    .bind(format!("Report created: {}", req.title))
    .bind(json!({ "report_type": req.report_type }))
    .execute(&state.db)
    .await.ok();

    // Audit log
    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'report_created', 'report', $2, $3)"#
    )
    .bind(uid)
    .bind(report_id.to_string())
    .bind(json!({ "type": req.report_type }))
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "message": "Incident reported successfully",
        "report_id": report_id,
        "report": result_json,
        "next_steps": [
            "Your report has been logged and assigned a tracking ID",
            "You will be notified of status updates",
            "For immediate assistance, call Cyber Crime Helpline: 1930",
            "For emergencies, call: 112"
        ]
    })))
}

pub async fn upload_evidence(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UploadEvidenceRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    use base64::Engine;
    let file_data = base64::engine::general_purpose::STANDARD
        .decode(&req.file_data_base64)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid base64: {}", e)))?;

    let file_hash = crate::utils::crypto::sha256_hex_bytes(&file_data);
    let mime_type = infer::get(&file_data).map(|f| f.mime_type().to_string()).unwrap_or("unknown".into());

    // Store evidence
    let evidence_id = uuid::Uuid::new_v4();
    let _ = sqlx::query(
        r#"INSERT INTO evidence (id, incident_id, user_id, filename, file_hash, file_size, mime_type, sha256, metadata)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#
    )
    .bind(evidence_id)
    .bind(&req.report_id)
    .bind(uid)
    .bind(&req.filename)
    .bind(&file_hash)
    .bind(file_data.len() as i64)
    .bind(&mime_type)
    .bind(&file_hash)
    .bind(json!({ "description": req.description }))
    .execute(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({
        "message": "Evidence uploaded successfully",
        "evidence_id": evidence_id,
        "file_hash": file_hash,
        "file_size": file_data.len(),
        "mime_type": mime_type
    })))
}

pub async fn report_website(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ReportWebsiteRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let domain = req.url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").to_lowercase();

    // Add to threat intel
    let _ = sqlx::query(
        r#"INSERT INTO threat_intel_entries (entry_type, value, threat_level, source, metadata)
           VALUES ('phishing_domain', $1, 'high', 'user_report', $2)
           ON CONFLICT (entry_type, value) DO UPDATE SET last_seen = NOW(), metadata = $2"#
    )
    .bind(&domain)
    .bind(json!({ "url": req.url, "reason": req.reason, "category": req.category, "reported_by": uid }))
    .execute(&state.db)
    .await;

    // Create a report entry
    let report_id = uuid::Uuid::new_v4();
    let _ = sqlx::query(
        r#"INSERT INTO reports (id, user_id, report_type, title, description, priority, details)
           VALUES ($1, $2, 'malicious_website', $3, $4, 'high', $5)"#
    )
    .bind(report_id)
    .bind(uid)
    .bind(format!("Malicious website: {}", domain))
    .bind(&req.reason)
    .bind(json!({ "url": req.url, "category": req.category }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Website reported successfully",
        "domain": domain,
        "report_id": report_id,
        "note": "This domain has been added to our threat database to protect other users."
    })))
}

pub async fn report_financial_fraud(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ReportFinancialRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    // Create report
    let report_id = uuid::Uuid::new_v4();
    let _ = sqlx::query(
        r#"INSERT INTO reports (id, user_id, report_type, title, description, priority, details)
           VALUES ($1, $2, 'financial_fraud', $3, $4, 'high', $5)"#
    )
    .bind(report_id)
    .bind(uid)
    .bind(format!("Financial fraud: {}", req.fraud_type))
    .bind(&req.description)
    .bind(json!({
        "fraud_type": req.fraud_type,
        "amount": req.amount,
        "upi_id": req.upi_id,
        "bank_name": req.bank_name,
        "transaction_ref": req.transaction_ref
    }))
    .execute(&state.db)
    .await;

    // If UPI ID provided, add to threat intel
    if let Some(upi) = &req.upi_id {
        let _ = sqlx::query(
            r#"INSERT INTO threat_intel_entries (entry_type, value, threat_level, source, metadata)
               VALUES ('upi_fraud', $1, 'critical', 'user_report', $2)
               ON CONFLICT (entry_type, value) DO UPDATE SET last_seen = NOW(), metadata = $2"#
        )
        .bind(upi)
        .bind(json!({ "fraud_type": req.fraud_type, "amount": req.amount, "reported_by": uid }))
        .execute(&state.db)
        .await;
    }

    Ok(ok(json!({
        "message": "Financial fraud report submitted",
        "report_id": report_id,
        "priority": "high",
        "next_steps": [
            "Report to bank immediately to block/freeze transactions",
            "File complaint on cybercrime.gov.in",
            "Call Cyber Crime Helpline: 1930",
            "File FIR at nearest police station",
            if req.amount.unwrap_or(0.0) > 100000.0 {
                "Consider filing complaint with RBI Ombudsman"
            } else {
                "Keep all transaction records safe"
            }
        ],
        "helplines": {
            "cyber_crime": "1930",
            "national_emergency": "112",
            "banking_ombudsman": "14448"
        }
    })))
}

pub async fn get_report(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(report_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();
    let rid = uuid::Uuid::parse_str(&report_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid report ID"))?;

    let report = sqlx::query(
        r#"SELECT id, report_type, title, description, status, priority, details, created_at, updated_at
           FROM reports WHERE id = $1 AND user_id = $2"#,
    )
    .bind(rid)
    .bind(uid)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Report not found"))?;
    let report_json = crate::utils::response::row_to_json(&report);

    // Get evidence
    let evidence = sqlx::query(
        r#"SELECT id, filename, file_hash, file_size, mime_type, uploaded_at
           FROM evidence WHERE incident_id = $1"#,
    )
    .bind(&report_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let evidence_json = crate::utils::response::rows_to_json(&evidence);

    Ok(ok(json!({
        "report": report_json,
        "evidence": evidence_json,
        "evidence_count": evidence.len()
    })))
}

pub async fn update_status(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(report_id): Path<String>,
    Json(req): Json<UpdateStatusRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();
    let rid = uuid::Uuid::parse_str(&report_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid report ID"))?;

    let valid_statuses = ["pending", "in_review", "investigating", "resolved", "closed", "escalated"];
    if !valid_statuses.contains(&req.status.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid status"));
    }

    sqlx::query!(
        r#"UPDATE reports SET status = $1, updated_at = NOW() WHERE id = $2 AND user_id = $3"#,
        req.status, rid, uid
    )
    .execute(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    // Add timeline entry
    let _ = sqlx::query(
        r#"INSERT INTO incident_timeline (incident_id, user_id, event_type, description, metadata)
           VALUES ($1, $2, 'status_updated', $3, $4)"#
    )
    .bind(report_id.clone())
    .bind(uid)
    .bind(format!("Status updated to: {}", req.status))
    .bind(json!({ "notes": req.notes }))
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "message": "Report status updated",
        "report_id": report_id,
        "new_status": req.status
    })))
}

/// Sanitise text for the PDF's built-in Helvetica (WinAnsi) encoding:
/// keep printable ASCII/Latin-1, replace everything else (emoji, etc.).
fn pdf_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else if (0x20..0x7F).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Greedy word-wrap at `max_chars` columns.
fn wrap(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
        // Hard-break very long single words
        while current.len() > max_chars {
            let (head, tail) = current.split_at(max_chars);
            lines.push(head.to_string());
            current = tail.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

pub async fn generate_pdf(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(report_id): Path<String>,
) -> Result<axum::response::Response, (StatusCode, Json<Value>)> {
    use axum::response::IntoResponse;
    use printpdf::{BuiltinFont, Mm, PdfDocument};

    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();
    let rid = uuid::Uuid::parse_str(&report_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid report ID"))?;

    let report = sqlx::query(
        r#"SELECT id, report_type, title, description, status, priority, details, created_at
           FROM reports WHERE id = $1 AND user_id = $2"#,
    )
    .bind(rid)
    .bind(uid)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Report not found"))?;
    let report_json = crate::utils::response::row_to_json(&report);

    let evidence = sqlx::query(
        r#"SELECT filename, file_hash, file_size, mime_type, uploaded_at
           FROM evidence WHERE incident_id = $1"#,
    )
    .bind(&report_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let evidence_json = crate::utils::response::rows_to_json(&evidence);

    let timeline = sqlx::query(
        r#"SELECT event_type, description, occurred_at
           FROM incident_timeline WHERE incident_id = $1
           ORDER BY occurred_at ASC"#,
    )
    .bind(&report_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let timeline_json = crate::utils::response::rows_to_json(&timeline);

    // ---- Build the report as logical lines, then paginate ----
    let mut lines: Vec<(String, bool)> = Vec::new(); // (text, is_heading)
    fn push(lines: &mut Vec<(String, bool)>, text: String, heading: bool) {
        for l in wrap(&pdf_safe(&text), 92) {
            lines.push((l, heading));
        }
    }

    push(&mut lines, "CYBERSHIELD AI - CYBERCRIME INCIDENT REPORT".into(), true);
    push(&mut lines, "=".repeat(60), false);
    push(&mut lines, format!("Report ID    : {}", report_json["id"]), false);
    push(&mut lines, format!("Title        : {}", report_json["title"]), false);
    push(
        &mut lines,
        format!(
            "Type         : {}    Priority: {}    Status: {}",
            report_json["report_type"], report_json["priority"], report_json["status"]
        ),
        false,
    );
    push(&mut lines, format!("Filed at     : {}", report_json["created_at"]), false);
    push(
        &mut lines,
        format!("Generated at : {} (UTC)", chrono::Utc::now().to_rfc3339()),
        false,
    );
    push(&mut lines, String::new(), false);
    push(&mut lines, "DESCRIPTION".into(), true);
    push(
        &mut lines,
        report_json["description"]
            .as_str()
            .unwrap_or("(no description)")
            .to_string(),
        false,
    );

    push(&mut lines, String::new(), false);
    push(&mut lines, format!("EVIDENCE ({})", evidence_json.len()), true);
    if evidence_json.is_empty() {
        push(&mut lines, "No evidence files attached.".into(), false);
    }
    for (i, ev) in evidence_json.iter().enumerate() {
        push(
            &mut lines,
            format!(
                "{}. {} [{}] {} bytes | SHA-256: {} | added {}",
                i + 1,
                ev["filename"],
                ev["mime_type"],
                ev["file_size"],
                ev["file_hash"],
                ev["uploaded_at"]
            ),
            false,
        );
    }

    push(&mut lines, String::new(), false);
    push(&mut lines, format!("INCIDENT TIMELINE ({})", timeline_json.len()), true);
    if timeline_json.is_empty() {
        push(&mut lines, "No timeline events recorded.".into(), false);
    }
    for ev in &timeline_json {
        push(
            &mut lines,
            format!("[{}] {}: {}", ev["occurred_at"], ev["event_type"], ev["description"]),
            false,
        );
    }

    push(&mut lines, String::new(), false);
    push(&mut lines, "INTEGRITY & CHAIN OF CUSTODY".into(), true);
    push(
        &mut lines,
        "All file hashes are SHA-256, recorded at time of upload.".into(),
        false,
    );
    push(
        &mut lines,
        "Evidence hashes can be re-verified via /api/v1/forensics/verify-hash.".into(),
        false,
    );
    push(&mut lines, String::new(), false);
    push(
        &mut lines,
        "Cyber Crime Helpline: 1930 | Emergency: 112 | https://cybercrime.gov.in".into(),
        false,
    );
    push(
        &mut lines,
        "This report was generated by CyberShield AI.".into(),
        false,
    );

    // ---- Render to PDF (A4, paginated) ----
    const PAGE_LINES: usize = 48;
    let (doc, page1, layer1) =
        PdfDocument::new("CyberShield AI Incident Report", Mm(210.0), Mm(297.0), "Layer 1");
    let regular = doc
        .add_builtin_font(BuiltinFont::Helvetica)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PDF font error: {}", e)))?;
    let bold = doc
        .add_builtin_font(BuiltinFont::HelveticaBold)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PDF font error: {}", e)))?;

    let mut page_idx = page1;
    let mut layer_idx = layer1;

    for (chunk_i, chunk) in lines.chunks(PAGE_LINES).enumerate() {
        if chunk_i > 0 {
            let (p, l) = doc.add_page(Mm(210.0), Mm(297.0), "Layer 1");
            page_idx = p;
            layer_idx = l;
        }
        let layer = doc.get_page(page_idx).get_layer(layer_idx);
        let mut y = 280.0f32;
        for (text, heading) in chunk {
            if !text.is_empty() {
                let (font, size): (&printpdf::IndirectFontRef, f32) = if *heading {
                    (&bold, 11.0)
                } else {
                    (&regular, 10.0)
                };
                layer.use_text(text, size, Mm(20.0), Mm(y), font);
            }
            y -= if *heading { 6.5 } else { 5.0 };
        }
    }

    let bytes = doc
        .save_to_bytes()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("PDF save error: {}", e)))?;

    let filename = format!("cybershield-report-{}.pdf", report_id);
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/pdf".to_string()),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", filename),
            ),
        ],
        bytes,
    )
        .into_response())
}

pub async fn indian_guidance(
    State(_state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    Ok(ok(json!({
        "cybercrime_reporting": {
            "online_portal": "https://cybercrime.gov.in",
            "helpline": "1930",
            "emergency": "112",
            "process": [
                "1. Report online at cybercrime.gov.in or call 1930",
                "2. File FIR at nearest police station",
                "3. Report to your bank immediately (block/freeze)",
                "4. Keep all evidence (screenshots, transaction IDs, messages)",
                "5. Follow up with investigating officer"
            ]
        },
        "financial_fraud": {
            "immediate_steps": [
                "Call your bank immediately to block the transaction",
                "Report on cybercrime.gov.in within 24 hours (golden window for fund reversal)",
                "Call 1930 for immediate assistance",
                "File complaint with bank's grievance officer",
                "Keep transaction reference numbers safe"
            ],
            "time_limits": {
                "bank_notification": "Within 24 hours of fraud",
                "fund_reversal_window": "Critical first 24-72 hours",
                "police_complaint": "As soon as possible"
            }
        },
        "digital_arrest_scam": {
            "warning": "There is NO concept of 'digital arrest' in Indian law. Police cannot arrest you over video calls.",
            "steps": [
                "Hang up immediately",
                "Do NOT share any personal information",
                "Do NOT transfer any money",
                "Report to 1930 / cybercrime.gov.in",
                "Visit nearest police station to verify"
            ]
        },
        "important_laws": {
            "IT_Act_2000": "Information Technology Act, 2000",
            "IPC_Section_420": "Cheating and dishonesty",
            "IPC_Section_463": "Forgery",
            "RBI_Guidelines": "Banking regulations for fraud",
            "DPDP_Act_2023": "Digital Personal Data Protection Act"
        },
        "useful_resources": {
            "cybercrime_portal": "https://cybercrime.gov.in",
            "rbi_ombudsman": "https://cms.rbi.org.in",
            "consumer_court": "consumerhelpline.gov.in",
            "trai_spam": "https://www.trai.gov.in"
        }
    })))
}
