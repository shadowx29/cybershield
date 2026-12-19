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
pub struct PermissionsRequest {
    pub permissions: Vec<String>,
}

#[derive(Deserialize)]
pub struct ManifestRequest {
    pub manifest_content: String,
}

#[derive(Deserialize)]
pub struct SignatureRequest {
    pub signature_info: String,
}

#[derive(Deserialize)]
pub struct SecretsRequest {
    pub content: String,
}

// ============ DANGEROUS ANDROID PERMISSIONS ============

const DANGEROUS_PERMISSIONS: &[(&str, &str, i32)] = &[
    ("android.permission.READ_SMS", "Can read your text messages", 30),
    ("android.permission.SEND_SMS", "Can send text messages (may use your balance)", 35),
    ("android.permission.RECEIVE_SMS", "Can intercept incoming SMS", 30),
    ("android.permission.READ_CONTACTS", "Can read all your contacts", 20),
    ("android.permission.WRITE_CONTACTS", "Can modify your contacts", 20),
    ("android.permission.READ_CALL_LOG", "Can read your call history", 25),
    ("android.permission.WRITE_CALL_LOG", "Can modify your call history", 25),
    ("android.permission.PROCESS_OUTGOING_CALLS", "Can intercept outgoing calls", 30),
    ("android.permission.RECORD_AUDIO", "Can record audio (microphone)", 25),
    ("android.permission.CAMERA", "Can use your camera", 20),
    ("android.permission.ACCESS_FINE_LOCATION", "Can track your exact location", 25),
    ("android.permission.ACCESS_COARSE_LOCATION", "Can track your approximate location", 15),
    ("android.permission.READ_PHONE_STATE", "Can read phone status and identity", 15),
    ("android.permission.READ_EXTERNAL_STORAGE", "Can read your files", 20),
    ("android.permission.WRITE_EXTERNAL_STORAGE", "Can modify your files", 25),
    ("android.permission.INSTALL_PACKAGES", "Can install other apps", 40),
    ("android.permission.SYSTEM_ALERT_WINDOW", "Can draw over other apps (overlay attack)", 35),
    ("android.permission.BIND_ACCESSIBILITY_SERVICE", "Can control your device via accessibility", 45),
    ("android.permission.BIND_DEVICE_ADMIN", "Can become a device administrator", 40),
    ("android.permission.READ_PRIVILEGED_PHONE_STATE", "Can read privileged phone info", 35),
    ("android.permission.MANAGE_EXTERNAL_STORAGE", "Can access all files", 30),
    ("android.permission.REQUEST_INSTALL_PACKAGES", "Can request app installation", 35),
    ("android.permission.QUERY_ALL_PACKAGES", "Can see all installed apps", 20),
    ("android.permission.GET_TASKS", "Can see running tasks", 15),
    ("android.permission.READ_LOGS", "Can read system logs", 30),
];

const SUSPICIOUS_COMPONENT_PATTERNS: &[(&str, &str, i32)] = &[
    ("BroadcastReceiver", "Can intercept system broadcasts", 10),
    ("AccessibilityService", "Can control device actions", 35),
    ("DeviceAdminReceiver", "Can gain admin privileges", 30),
    ("VpnService", "Can intercept all network traffic", 40),
    ("NotificationListenerService", "Can read all notifications", 30),
    ("MediaProjection", "Can capture screen content", 35),
    ("UsageStatsManager", "Can track app usage", 15),
    ("KeyguardManager", "Can interact with lock screen", 25),
    ("TelephonyManager", "Can access telephony data", 20),
    ("SmsManager", "Can send SMS messages", 30),
];

// ============ ENDPOINTS ============

pub async fn scan_apk(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut filename = String::new();
    let mut file_data = Vec::new();

    while let Some(field) = multipart.next_field().await
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Multipart error: {}", e)))? {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            filename = field.file_name().unwrap_or("unknown.apk").to_string();
            file_data = field.bytes().await
                .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("File read error: {}", e)))?
                .to_vec();
        }
    }

    if file_data.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "No file uploaded"));
    }

    // Verify it's a ZIP/APK file (APKs are ZIP archives)
    let is_zip = file_data.len() > 3 && file_data[0] == 0x50 && file_data[1] == 0x4B;
    if !is_zip {
        return Err(err(StatusCode::BAD_REQUEST, "File is not a valid APK (ZIP) file"));
    }

    // Generate file hash
    let file_hash = crate::utils::crypto::sha256_hex_bytes(&file_data);

    // Analyze file content (simplified static analysis)
    let content_str = String::from_utf8_lossy(&file_data);

    // Check for hardcoded secrets in binary content
    let secret_patterns = [
        ("api_key", 25),
        ("apikey", 25),
        ("secret", 20),
        ("password", 25),
        ("private_key", 30),
        ("aws_access", 35),
        ("firebase", 20),
        ("sk_live", 35),
        ("AIza", 25),
    ];

    let mut hardcoded_secrets: Vec<String> = Vec::new();
    let mut secret_score = 0;

    for (pattern, weight) in secret_patterns {
        if content_str.to_lowercase().contains(pattern) {
            hardcoded_secrets.push(format!("Found '{}' pattern in binary", pattern));
            secret_score += weight;
        }
    }

    // Check for suspicious URLs
    let url_patterns = ["http://", "https://", ".php", "admin", "eval(", "exec(", "Runtime.getRuntime"];
    let mut suspicious_urls: Vec<String> = Vec::new();
    for pattern in url_patterns {
        if content_str.contains(pattern) {
            suspicious_urls.push(format!("Found '{}'", pattern));
        }
    }

    // Check for suspicious strings
    let malware_indicators = [
        ("dex", "Contains DEX code"),
        ("su ", "References superuser (root)"),
        ("chmod", "Changes file permissions"),
        ("/data/data", "Accesses app data directories"),
        ("content://", "Accesses content providers"),
    ];

    let mut indicators: Vec<String> = Vec::new();
    for (pattern, desc) in malware_indicators {
        if content_str.contains(pattern) {
            indicators.push(desc.to_string());
        }
    }

    // Calculate risk score
    let base_score = 20;
    let risk_score = (base_score + secret_score + (suspicious_urls.len() as i32 * 5)).min(100);

    // Store scan
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO apk_scans (filename, file_hash, risk_score, dangerous_permissions, suspicious_components, hardcoded_secrets, details, user_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#
    )
    .bind(&filename)
    .bind(&file_hash)
    .bind(risk_score)
    .bind(&hardcoded_secrets)
    .bind(&indicators)
    .bind(&suspicious_urls)
    .bind(json!({ "file_size": file_data.len() }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "filename": filename,
        "file_hash": file_hash,
        "file_size": file_data.len(),
        "risk_score": risk_score,
        "risk_level": crate::routes::url_scanner::get_risk_level_public(risk_score),
        "hardcoded_secrets": hardcoded_secrets,
        "suspicious_findings": suspicious_urls,
        "malware_indicators": indicators,
        "recommendation": if risk_score >= 50 {
            "🚫 High risk APK. Do NOT install. Multiple security concerns detected."
        } else if risk_score >= 30 {
            "⚠️ Moderate risk. Review permissions carefully before installing."
        } else {
            "✅ APK shows some normal patterns. Always verify source."
        }
    })))
}

pub async fn analyze_permissions(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<PermissionsRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut dangerous: Vec<Value> = Vec::new();
    let mut total_score = 0;

    for permission in &req.permissions {
        for (perm, desc, weight) in DANGEROUS_PERMISSIONS {
            if permission == perm {
                dangerous.push(json!({
                    "permission": permission,
                    "risk_description": desc,
                    "risk_points": weight
                }));
                total_score += weight;
                break;
            }
        }
    }

    // Check for dangerous combinations
    let has_sms = req.permissions.iter().any(|p| p.contains("SMS"));
    let has_contacts = req.permissions.iter().any(|p| p.contains("CONTACTS"));
    let has_overlay = req.permissions.iter().any(|p| p.contains("SYSTEM_ALERT_WINDOW"));

    let mut combination_warnings: Vec<String> = Vec::new();
    if has_sms && has_contacts {
        combination_warnings.push("SMS + Contacts access could enable contact-aware SMS fraud".into());
    }
    if has_overlay && has_sms {
        combination_warnings.push("Overlay + SMS access could enable screen overlay phishing".into());
    }

    let risk_score = (total_score).min(100);

    Ok(ok(json!({
        "total_permissions": req.permissions.len(),
        "dangerous_permissions": dangerous,
        "dangerous_count": dangerous.len(),
        "combination_warnings": combination_warnings,
        "risk_score": risk_score,
        "risk_level": crate::routes::url_scanner::get_risk_level_public(risk_score)
    })))
}

pub async fn analyze_manifest(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ManifestRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let content = &req.manifest_content;
    let mut score = 0;
    let mut findings: Vec<Value> = Vec::new();

    // Check for exported components
    if content.contains("android:exported=\"true\"") {
        score += 15;
        findings.push(json!({
            "type": "exported_components",
            "severity": "medium",
            "message": "App has exported components accessible to other apps"
        }));
    }

    // Check for debuggable
    if content.contains("android:debuggable=\"true\"") {
        score += 25;
        findings.push(json!({
            "type": "debuggable",
            "severity": "high",
            "message": "App is debuggable — can be reverse engineered easily"
        }));
    }

    // Check for allowBackup
    if content.contains("android:allowBackup=\"true\"") {
        score += 15;
        findings.push(json!({
            "type": "allow_backup",
            "severity": "medium",
            "message": "App allows backup — data can be extracted via ADB"
        }));
    }

    // Check for cleartext traffic
    if content.contains("usesCleartextTraffic=\"true\"") {
        score += 20;
        findings.push(json!({
            "type": "cleartext_traffic",
            "severity": "high",
            "message": "App allows cleartext HTTP traffic — data can be intercepted"
        }));
    }

    // Scan for suspicious component / service classes declared in the manifest
    for (pattern, message, weight) in SUSPICIOUS_COMPONENT_PATTERNS {
        let declared = content.contains(pattern);
        // Generic receivers appear in nearly every app — only flag them when exported
        let interesting = declared
            && (*pattern != "BroadcastReceiver" || content.contains("android:exported=\"true\""));
        if interesting {
            score += weight;
            findings.push(json!({
                "type": "suspicious_component",
                "severity": if *weight >= 30 { "high" } else { "medium" },
                "component": pattern,
                "message": message
            }));
        }
    }

    // Check for custom permissions
    if content.contains("android:permission=") && !content.contains("android:permission=\"android.permission") {
        score += 10;
        findings.push(json!({
            "type": "custom_permissions",
            "severity": "low",
            "message": "App defines custom permissions"
        }));
    }

    // Extract and check minSdkVersion
    if let Some(start) = content.find("minSdkVersion") {
        let after = &content[start..];
        if let Some(num_start) = after.find('"') {
            let after_quote = &after[num_start + 1..];
            if let Some(num_end) = after_quote.find('"') {
                if let Ok(min_sdk) = after_quote[..num_end].parse::<i32>() {
                    if min_sdk < 21 {
                        score += 10;
                        findings.push(json!({
                            "type": "old_min_sdk",
                            "severity": "medium",
                            "message": format!("minSdkVersion {} is very old (below Android 5.0)", min_sdk)
                        }));
                    }
                }
            }
        }
    }

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": crate::routes::url_scanner::get_risk_level_public(score),
        "findings": findings,
        "total_findings": findings.len()
    })))
}

pub async fn analyze_signature(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<SignatureRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let sig = &req.signature_info;
    let mut score = 0;
    let mut findings: Vec<String> = Vec::new();

    // Check for known debug signatures
    if sig.contains("Android Debug") || sig.contains("CN=Android Debug") {
        score += 30;
        findings.push("Signed with debug certificate — not production-ready (+30)".into());
    }

    // Check for known test keys
    if sig.contains("testkey") || sig.contains("platform") || sig.contains("media") {
        score += 35;
        findings.push("Uses Android test/platform keys — NOT a legitimate app signature (+35)".into());
    }

    // Check signature length (proper signatures are long)
    if sig.len() < 100 {
        score += 20;
        findings.push("Signature appears too short (+20)".into());
    }

    Ok(ok(json!({
        "risk_score": score.min(100),
        "risk_level": crate::routes::url_scanner::get_risk_level_public(score),
        "findings": findings
    })))
}

pub async fn detect_secrets(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<SecretsRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let content = &req.content;
    let mut secrets: Vec<Value> = Vec::new();
    let mut score = 0;

    // Secret patterns
    let patterns: &[(&str, &str, &str, i32)] = &[
        ("API Key", r#"(?i)(api[_-]?key\s*[=:]\s*['"][A-Za-z0-9_\-]{20,}['"])"#, "Exposed API key", 30),
        ("AWS Key", r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", 40),
        ("Google API", r"AIza[0-9A-Za-z_\-]{35}", "Google API Key", 35),
        ("Private Key", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "Private key found", 45),
        ("JWT", r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", "JWT token", 25),
        ("Generic Secret", r#"(?i)(secret|password|passwd|pwd)\s*[=:]\s*['"][^'"]{6,}['"]"#, "Hardcoded credential", 30),
        ("Database URL", r#"(?i)(postgres|mysql|mongodb)://[^\s'"]+"#, "Database connection string", 35),
        ("Stripe Key", r"sk_live_[0-9a-zA-Z]{24,}", "Stripe live secret key", 45),
        ("Slack Token", r"xox[baprs]-[0-9A-Za-z\-]+", "Slack token", 40),
        ("GitHub Token", r"gh[pousr]_[A-Za-z0-9]{36,}", "GitHub token", 40),
    ];

    for (name, pattern, desc, weight) in patterns {
        if let Ok(re) = regex::Regex::new(pattern) {
            if re.is_match(content) {
                secrets.push(json!({
                    "type": name,
                    "description": desc,
                    "risk_points": weight
                }));
                score += weight;
            }
        }
    }

    Ok(ok(json!({
        "secrets_found": secrets.len(),
        "secrets": secrets,
        "risk_score": score.min(100),
        "risk_level": crate::routes::url_scanner::get_risk_level_public(score),
        "recommendation": if score > 0 {
            "🔑 Hardcoded secrets found. These should be moved to secure configuration."
        } else {
            "✅ No obvious hardcoded secrets detected."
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
        r#"SELECT id, filename, file_hash, risk_score, scanned_at
           FROM apk_scans WHERE user_id = $1 ORDER BY scanned_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "history": crate::utils::response::rows_to_json(&history) })))
}
