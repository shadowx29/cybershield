use axum::{
    extract::{Path, State, Json},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};

// ============ REQUEST TYPES ============

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username_or_email: String,
    pub password: String,
    /// TOTP code, required when the account has 2FA enabled.
    pub totp_code: Option<String>,
}

#[derive(Deserialize)]
pub struct Verify2FARequest {
    pub user_id: String,
    pub code: String,
}

#[derive(Deserialize)]
pub struct TwoFACodeRequest {
    pub code: String,
}

// ============ TOTP 2FA HELPERS ============

fn build_totp(secret_b32: &str, account: &str) -> Result<totp_rs::Totp, String> {
    let secret = totp_rs::Secret::try_from_base32(secret_b32)
        .map_err(|e| format!("Invalid TOTP secret: {}", e))?;
    totp_rs::Builder::new()
        .with_secret(secret)
        .with_account_name(account)
        .with_issuer(Some("CyberShield AI"))
        .build()
        .map_err(|e| format!("TOTP build error: {}", e))
}

fn verify_totp_code(secret_b32: &str, account: &str, code: &str) -> bool {
    build_totp(secret_b32, account)
        .map(|totp| totp.check_current(code.trim()).is_some())
        .unwrap_or(false)
}

#[derive(Deserialize)]
pub struct UpdateProfileRequest {
    pub username: Option<String>,
    pub email: Option<String>,
    pub two_factor_enabled: Option<bool>,
}

// ============ HANDLERS ============

pub async fn register(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // Validate inputs
    if req.username.len() < 3 {
        return Err(err(StatusCode::BAD_REQUEST, "Username must be at least 3 characters"));
    }
    if req.password.len() < 8 {
        return Err(err(StatusCode::BAD_REQUEST, "Password must be at least 8 characters"));
    }
    if !req.email.contains('@') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid email format"));
    }

    // Hash password
    let password_hash = crate::utils::crypto::hash_password(&req.password)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Hash error: {}", e)))?;

    // Insert user
    let result = sqlx::query!(
        r#"INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3)
           RETURNING id, username, email, role, security_score, two_factor_enabled, created_at"#,
        req.username, req.email, password_hash
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate") {
            err(StatusCode::CONFLICT, "Username or email already exists")
        } else {
            err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e))
        }
    })?;

    let user_json = json!({
        "id": result.id,
        "username": result.username,
        "email": result.email,
        "role": result.role,
        "security_score": result.security_score,
        "two_factor_enabled": result.two_factor_enabled,
        "created_at": result.created_at.map(|t| t.to_rfc3339())
    });

    // Create audit log
    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, details)
           VALUES ($1, 'user_registered', 'user', $2)"#
    )
    .bind(result.id)
    .bind(json!({ "username": req.username }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "User registered successfully",
        "user": user_json
    })))
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user = sqlx::query!(
        r#"SELECT id, username, email, password_hash, role, two_factor_enabled, two_factor_secret, security_score
           FROM users WHERE username = $1 OR email = $1 LIMIT 1"#,
        req.username_or_email
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Invalid credentials"))?;

    // Verify password
    let valid = crate::utils::crypto::verify_password(&req.password, &user.password_hash)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid credentials"))?;

    if !valid {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid credentials"));
    }

    // Enforce two-factor authentication when enabled
    if user.two_factor_enabled.unwrap_or(false) {
        let code = req.totp_code.as_deref().unwrap_or("");
        let verified = user
            .two_factor_secret
            .as_deref()
            .map(|secret| verify_totp_code(secret, &user.username, code))
            .unwrap_or(false);

        if !verified {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": true,
                    "message": "Two-factor authentication code required or invalid",
                    "requires_2fa": true
                })),
            ));
        }
    }

    // Generate JWT
    let token = crate::utils::crypto::generate_jwt(
        &user.id.to_string(),
        user.role.as_deref().unwrap_or("user"),
        &state.jwt_secret,
    )
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Token error: {}", e)))?;

    // Store session
    let token_hash = crate::utils::crypto::sha256_hex(&token);
    let _ = sqlx::query(
        r#"INSERT INTO sessions (user_id, token_hash, expires_at)
           VALUES ($1, $2, NOW() + INTERVAL '7 days')"#
    )
    .bind(&user.id)
    .bind(&token_hash)
    .execute(&state.db)
    .await;

    // Audit log
    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type) VALUES ($1, 'login', 'auth')"#
    )
    .bind(&user.id)
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Login successful",
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "security_score": user.security_score,
            "two_factor_enabled": user.two_factor_enabled
        }
    })))
}

pub async fn verify_2fa(
    State(state): State<Arc<AppState>>,
    Json(req): Json<Verify2FARequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let uid = uuid::Uuid::parse_str(&req.user_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid user ID"))?;

    let user = sqlx::query!(
        r#"SELECT username, two_factor_secret, two_factor_enabled FROM users WHERE id = $1"#,
        uid
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    let verified = match user.two_factor_secret.as_deref() {
        Some(secret) => verify_totp_code(secret, &user.username, &req.code),
        None => false,
    };

    Ok(ok(json!({
        "verified": verified,
        "enabled": user.two_factor_enabled.unwrap_or(false)
    })))
}

pub async fn setup_2fa(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid user ID"))?;

    let user = sqlx::query!(
        r#"SELECT username, two_factor_enabled FROM users WHERE id = $1"#,
        uid
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if user.two_factor_enabled.unwrap_or(false) {
        return Err(err(
            StatusCode::CONFLICT,
            "Two-factor authentication is already enabled. Disable it first.",
        ));
    }

    // Generate a fresh secret and persist it (activation happens on enable)
    let secret = totp_rs::Secret::generate();
    let secret_b32 = secret.to_base32();

    let totp = build_totp(&secret_b32, &user.username)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let otpauth_url = totp
        .to_url()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    sqlx::query!(
        r#"UPDATE users SET two_factor_secret = $1, updated_at = NOW() WHERE id = $2"#,
        secret_b32,
        uid
    )
    .execute(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, details)
           VALUES ($1, '2fa_setup', 'user', $2)"#,
    )
    .bind(uid)
    .bind(json!({ "action": "totp_secret_generated" }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Scan the otpauth URL with an authenticator app (Google Authenticator, Authy, Microsoft Authenticator), then call /api/auth/2fa/enable with a valid code.",
        "secret": secret_b32,
        "otpauth_url": otpauth_url,
        "algorithm": "SHA1",
        "digits": 6,
        "period_secs": 30,
        "enabled": false
    })))
}

pub async fn enable_2fa(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TwoFACodeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid user ID"))?;

    let user = sqlx::query!(
        r#"SELECT username, two_factor_secret, two_factor_enabled FROM users WHERE id = $1"#,
        uid
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if user.two_factor_enabled.unwrap_or(false) {
        return Err(err(StatusCode::CONFLICT, "Two-factor authentication already enabled"));
    }

    let secret = user
        .two_factor_secret
        .as_deref()
        .ok_or_else(|| err(StatusCode::CONFLICT, "No pending 2FA setup. Call /api/auth/2fa/setup first."))?;

    if !verify_totp_code(secret, &user.username, &req.code) {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid or expired 2FA code"));
    }

    sqlx::query!(
        r#"UPDATE users SET two_factor_enabled = TRUE, updated_at = NOW() WHERE id = $1"#,
        uid
    )
    .execute(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, details)
           VALUES ($1, '2fa_enabled', 'user', $2)"#,
    )
    .bind(uid)
    .bind(json!({ "method": "totp" }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Two-factor authentication enabled successfully",
        "enabled": true
    })))
}

pub async fn disable_2fa(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TwoFACodeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid user ID"))?;

    let user = sqlx::query!(
        r#"SELECT username, two_factor_secret, two_factor_enabled FROM users WHERE id = $1"#,
        uid
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if !user.two_factor_enabled.unwrap_or(false) {
        return Err(err(StatusCode::CONFLICT, "Two-factor authentication is not enabled"));
    }

    let secret = user
        .two_factor_secret
        .as_deref()
        .ok_or_else(|| err(StatusCode::CONFLICT, "No 2FA secret on file"))?;

    if !verify_totp_code(secret, &user.username, &req.code) {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid or expired 2FA code"));
    }

    sqlx::query!(
        r#"UPDATE users SET two_factor_enabled = FALSE, two_factor_secret = NULL, updated_at = NOW()
           WHERE id = $1"#,
        uid
    )
    .execute(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, details)
           VALUES ($1, '2fa_disabled', 'user', $2)"#,
    )
    .bind(uid)
    .bind(json!({ "method": "totp" }))
    .execute(&state.db)
    .await;

    Ok(ok(json!({
        "message": "Two-factor authentication disabled",
        "enabled": false
    })))
}

pub async fn get_profile(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;

    let user = sqlx::query(
        r#"SELECT id, username, email, role, security_score, two_factor_enabled, is_active, created_at
           FROM users WHERE id = $1"#,
    )
    .bind(uuid::Uuid::parse_str(&user_id).unwrap_or_default())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    // Get recent scan count
    let scan_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM scan_history WHERE user_id = $1"#,
    )
    .bind(uuid::Uuid::parse_str(&user_id).unwrap_or_default())
    .fetch_one(&state.db)
    .await
    .unwrap_or(Some(0))
    .unwrap_or(0);

    let user_json = crate::utils::response::row_to_json(&user);

    Ok(ok(json!({
        "user": user_json,
        "total_scans": scan_count
    })))
}

pub async fn update_profile(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid user ID"))?;

    if let Some(username) = &req.username {
        sqlx::query!("UPDATE users SET username = $1, updated_at = NOW() WHERE id = $2", username, uid)
            .execute(&state.db)
            .await
            .map_err(|e| err(StatusCode::CONFLICT, &format!("Update failed: {}", e)))?;
    }

    if let Some(email) = &req.email {
        sqlx::query!("UPDATE users SET email = $1, updated_at = NOW() WHERE id = $2", email, uid)
            .execute(&state.db)
            .await
            .map_err(|e| err(StatusCode::CONFLICT, &format!("Update failed: {}", e)))?;
    }

    if let Some(two_fa) = req.two_factor_enabled {
        sqlx::query!("UPDATE users SET two_factor_enabled = $1, updated_at = NOW() WHERE id = $2", two_fa, uid)
            .execute(&state.db)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Update failed: {}", e)))?;
    }

    Ok(ok(json!({ "message": "Profile updated successfully" })))
}

pub async fn get_sessions(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let sessions = sqlx::query(
        r#"SELECT id, ip_address, user_agent, created_at, expires_at
           FROM sessions WHERE user_id = $1 AND expires_at > NOW()
           ORDER BY created_at DESC"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "sessions": crate::utils::response::rows_to_json(&sessions) })))
}

pub async fn revoke_session(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();
    let sid = uuid::Uuid::parse_str(&session_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid session ID"))?;

    sqlx::query!("DELETE FROM sessions WHERE id = $1 AND user_id = $2", sid, uid)
        .execute(&state.db)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "message": "Session revoked" })))
}

pub async fn security_score(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let user = sqlx::query!(
        r#"SELECT security_score, two_factor_enabled FROM users WHERE id = $1"#,
        uid
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    // Calculate breakdown
    let scan_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM scan_history WHERE user_id = $1"#,
    ).bind(uid).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    let completed_courses: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM enrollments WHERE user_id = $1 AND completed = TRUE"#,
    ).bind(uid).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    Ok(ok(json!({
        "security_score": user.security_score,
        "breakdown": {
            "base_score": 50,
            "two_factor_bonus": if user.two_factor_enabled.unwrap_or(false) { 20 } else { 0 },
            "scan_activity_bonus": std::cmp::min(scan_count * 2, 20),
            "learning_bonus": std::cmp::min(completed_courses * 5, 10)
        },
        "total_scans": scan_count,
        "courses_completed": completed_courses
    })))
}

// ============ USER DASHBOARD ============

pub async fn get_user_dashboard(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid user ID"))?;

    let count = |sql: &'static str| {
        let db = state.db.clone();
        async move {
            sqlx::query_scalar::<_, Option<i64>>(sql)
                .bind(uid)
                .fetch_one(&db)
                .await
                .unwrap_or(Some(0))
                .unwrap_or(0)
        }
    };

    let total_scans = count(r#"SELECT COUNT(*) FROM scan_history WHERE user_id = $1"#).await;
    let malicious_blocked = count(
        r#"SELECT COUNT(*) FROM scan_history WHERE user_id = $1 AND risk_score >= 50"#,
    )
    .await;
    let url_scans = count(r#"SELECT COUNT(*) FROM url_scans WHERE user_id = $1"#).await;
    let fraud_scans = count(r#"SELECT COUNT(*) FROM fraud_scans WHERE user_id = $1"#).await;
    let open_reports = count(
        r#"SELECT COUNT(*) FROM reports WHERE user_id = $1 AND status != 'resolved'"#,
    )
    .await;
    let courses_completed = count(
        r#"SELECT COUNT(*) FROM enrollments WHERE user_id = $1 AND completed = TRUE"#,
    )
    .await;
    let certificates = count(
        r#"SELECT COUNT(*) FROM enrollments WHERE user_id = $1 AND certificate_issued = TRUE"#,
    )
    .await;

    // Security score (same logic as /auth/security-score)
    let security: (Option<i32>, Option<bool>) = sqlx::query_as(
        r#"SELECT security_score, two_factor_enabled FROM users WHERE id = $1"#,
    )
    .bind(uid)
    .fetch_one(&state.db)
    .await
    .unwrap_or((None, None));
    let security_score: i64 = security.0.unwrap_or(50) as i64
        + if security.1.unwrap_or(false) { 20 } else { 0 }
        + std::cmp::min(total_scans * 2, 20)
        + std::cmp::min(courses_completed * 5, 10);

    // Recent activity feed (last 10 events across tables)
    let recent = sqlx::query(
        r#"SELECT scan_type as type, target as detail, risk_score, created_at
           FROM scan_history WHERE user_id = $1
           ORDER BY created_at DESC LIMIT 10"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Ok(ok(json!({
        "security_score": std::cmp::min(security_score, 100),
        "stats": {
            "total_scans": total_scans,
            "malicious_blocked": malicious_blocked,
            "url_scans": url_scans,
            "fraud_scans": fraud_scans,
            "open_reports": open_reports,
            "courses_completed": courses_completed,
            "certificates": certificates
        },
        "recent_activity": crate::utils::response::rows_to_json(&recent),
        "quick_actions": [
            { "action": "scan_url", "label": "Scan a suspicious URL", "endpoint": "/api/v1/url/scan" },
            { "action": "analyze_fraud", "label": "Analyze a suspicious message", "endpoint": "/api/v1/fraud/analyze" },
            { "action": "report_incident", "label": "Report a cybercrime", "endpoint": "/api/v1/report/incident" },
            { "action": "threat_lookup", "label": "Look up an IP / domain / hash", "endpoint": "/api/v1/threat-intel/ip" }
        ]
    })))
}
