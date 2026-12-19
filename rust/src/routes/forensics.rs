use axum::{
    extract::{Multipart, Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct HashRequest {
    pub data: String,
}

#[derive(Deserialize)]
pub struct VerifyHashRequest {
    pub data: String,
    pub expected_hash: String,
}

#[derive(Deserialize)]
pub struct EvidenceRequest {
    pub incident_id: String,
    pub filename: String,
    pub description: Option<String>,
    pub file_data_base64: Option<String>,
}

pub async fn analyze_file(
    State(_state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut filename = String::new();
    let mut file_data = Vec::new();

    while let Some(field) = multipart.next_field().await
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Multipart error: {}", e)))? {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            filename = field.file_name().unwrap_or("unknown").to_string();
            file_data = field.bytes().await
                .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("File read error: {}", e)))?
                .to_vec();
        }
    }

    if file_data.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "No file uploaded"));
    }

    // Generate hashes
    let sha256_hash = crate::utils::crypto::sha256_hex_bytes(&file_data);

    // Detect file type
    let mime_type = infer::get(&file_data)
        .map(|f| f.mime_type().to_string())
        .unwrap_or_else(|| "unknown".into());

    let extension = infer::get(&file_data)
        .map(|f| f.extension().to_string())
        .unwrap_or_default();

    // File metadata
    let file_size = file_data.len();

    // Analyze content for suspicious patterns
    let content_str = String::from_utf8_lossy(&file_data);
    let mut indicators: Vec<Value> = Vec::new();
    let mut risk_score = 0;

    // Check for executable patterns
    if file_data.len() > 2 && file_data[0] == 0x4D && file_data[1] == 0x5A {
        indicators.push(json!({"type": "executable", "description": "Windows PE executable (MZ header)", "severity": "high"}));
        risk_score += 30;
    }
    if file_data.len() > 4 && &file_data[0..4] == b"\x7fELF" {
        indicators.push(json!({"type": "executable", "description": "Linux ELF executable", "severity": "medium"}));
        risk_score += 20;
    }

    // Check for Office macros
    if mime_type.contains("officedocument") || mime_type.contains("msword") || mime_type.contains("msexcel") {
        if content_str.contains("Auto_Open") || content_str.contains("Document_Open") || content_str.contains("Workbook_Open") {
            indicators.push(json!({"type": "macro", "description": "Document contains auto-open macros", "severity": "critical"}));
            risk_score += 50;
        }
        if content_str.contains("Shell") || content_str.contains("WScript") {
            indicators.push(json!({"type": "vba", "description": "Document contains VBA script references", "severity": "high"}));
            risk_score += 35;
        }
    }

    // Check for scripts
    if content_str.contains("<script") && mime_type.contains("html") {
        indicators.push(json!({"type": "script", "description": "HTML contains embedded scripts", "severity": "medium"}));
        risk_score += 15;
    }

    // Check for suspicious strings
    let suspicious_patterns = [
        ("eval(", "Code evaluation function"),
        ("base64", "Base64 encoded content"),
        ("powershell", "PowerShell reference"),
        ("cmd.exe", "Command shell reference"),
        ("http://", "Insecure HTTP URL"),
        (".onion", "Tor hidden service"),
    ];

    for (pattern, desc) in suspicious_patterns {
        if content_str.contains(pattern) {
            indicators.push(json!({"type": "suspicious_string", "description": desc, "severity": "low"}));
            risk_score += 5;
        }
    }

    Ok(ok(json!({
        "filename": filename,
        "file_size": file_size,
        "mime_type": mime_type,
        "extension": extension,
        "sha256": sha256_hash,
        "risk_score": risk_score.min(100),
        "indicators": indicators,
        "indicator_count": indicators.len()
    })))
}

pub async fn generate_hash(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<HashRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let data = req.data.as_bytes();
    let sha256 = crate::utils::crypto::sha256_hex_bytes(data);

    Ok(ok(json!({
        "input_length": req.data.len(),
        "sha256": sha256,
        "algorithm": "SHA-256"
    })))
}

pub async fn verify_hash(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<VerifyHashRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let computed_hash = crate::utils::crypto::sha256_hex_bytes(req.data.as_bytes());
    let matches = computed_hash.eq_ignore_ascii_case(&req.expected_hash);

    Ok(ok(json!({
        "expected_hash": req.expected_hash,
        "computed_hash": computed_hash,
        "matches": matches,
        "verification": if matches { "✅ Hash verified — file integrity confirmed" } else { "❌ Hash mismatch — file may be tampered" }
    })))
}

pub async fn add_evidence(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<EvidenceRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    // Decode base64 file data if provided
    let (file_hash, file_size, mime_type) = if let Some(b64) = &req.file_data_base64 {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Invalid base64: {}", e)))?;

        let hash = crate::utils::crypto::sha256_hex_bytes(&data);
        let mime = infer::get(&data).map(|f| f.mime_type().to_string()).unwrap_or("unknown".into());
        (hash, data.len() as i64, mime)
    } else {
        (String::new(), 0, "unknown".to_string())
    };

    let result = sqlx::query(
        r#"INSERT INTO evidence (incident_id, user_id, filename, file_hash, file_size, mime_type, sha256, metadata)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, filename, file_hash, file_size, mime_type, uploaded_at"#,
    )
    .bind(&req.incident_id)
    .bind(uid)
    .bind(&req.filename)
    .bind(&file_hash)
    .bind(file_size)
    .bind(&mime_type)
    .bind(&file_hash)
    .bind(json!({ "description": req.description }))
    .fetch_one(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    let evidence_json = crate::utils::response::row_to_json(&result);

    // Add to timeline
    let _ = sqlx::query(
        r#"INSERT INTO incident_timeline (incident_id, user_id, event_type, description, metadata)
           VALUES ($1, $2, 'evidence_added', $3, $4)"#
    )
    .bind(&req.incident_id)
    .bind(uid)
    .bind(format!("Evidence added: {}", req.filename))
    .bind(json!({ "evidence_id": evidence_json["id"] }))
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "message": "Evidence added successfully",
        "evidence": evidence_json
    })))
}

pub async fn get_evidence(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(evidence_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();
    let eid = uuid::Uuid::parse_str(&evidence_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid evidence ID"))?;

    let evidence = sqlx::query(
        r#"SELECT id, incident_id, filename, file_hash, file_size, mime_type, metadata, sha256, uploaded_at
           FROM evidence WHERE id = $1 AND user_id = $2"#,
    )
    .bind(eid)
    .bind(uid)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Evidence not found"))?;

    Ok(ok(json!({ "evidence": crate::utils::response::row_to_json(&evidence) })))
}

pub async fn get_timeline(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(incident_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let timeline = sqlx::query(
        r#"SELECT id, event_type, description, metadata, occurred_at
           FROM incident_timeline WHERE incident_id = $1 AND user_id = $2
           ORDER BY occurred_at ASC"#,
    )
    .bind(&incident_id)
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let timeline_json = crate::utils::response::rows_to_json(&timeline);

    Ok(ok(json!({
        "incident_id": incident_id,
        "events": timeline_json,
        "total_events": timeline.len()
    })))
}

pub async fn generate_report(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(incident_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    // Gather all evidence
    let evidence = sqlx::query(
        r#"SELECT filename, file_hash, file_size, mime_type, uploaded_at
           FROM evidence WHERE incident_id = $1 AND user_id = $2
           ORDER BY uploaded_at ASC"#,
    )
    .bind(&incident_id)
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    // Gather timeline
    let timeline = sqlx::query(
        r#"SELECT event_type, description, metadata, occurred_at
           FROM incident_timeline WHERE incident_id = $1 AND user_id = $2
           ORDER BY occurred_at ASC"#,
    )
    .bind(&incident_id)
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Ok(ok(json!({
        "report": {
            "incident_id": incident_id,
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "generated_by": user_id,
            "evidence_count": evidence.len(),
            "evidence": crate::utils::response::rows_to_json(&evidence),
            "timeline_count": timeline.len(),
            "timeline": crate::utils::response::rows_to_json(&timeline),
            "integrity": {
                "note": "All file hashes are SHA-256",
                "chain_of_custody": "Evidence hashes recorded at time of upload"
            }
        }
    })))
}
