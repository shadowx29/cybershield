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
}

#[derive(Deserialize)]
pub struct UpdateProfileRequest {
    pub username: Option<String>,
    pub email: Option<String>,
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
           RETURNING id, username, email, role, security_score, created_at"#,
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
        r#"SELECT id, username, email, password_hash, role, security_score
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
            "security_score": user.security_score
        }
    })))
}

pub async fn get_profile(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;

    let user = sqlx::query(
        r#"SELECT id, username, email, role, security_score, is_active, created_at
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
        r#"SELECT security_score FROM users WHERE id = $1"#,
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
    let security: (Option<i32>,) = sqlx::query_as(
        r#"SELECT security_score FROM users WHERE id = $1"#,
    )
    .bind(uid)
    .fetch_one(&state.db)
    .await
    .unwrap_or((None,));
    let security_score: i64 = security.0.unwrap_or(50) as i64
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
