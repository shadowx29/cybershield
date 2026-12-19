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
pub struct UpdateUserRequest {
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub security_score: Option<i32>,
}

// ============ ADMIN MIDDLEWARE (simplified) ============

async fn require_admin(state: &Arc<AppState>, headers: &axum::http::HeaderMap) -> Result<String, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let user = sqlx::query!(
        r#"SELECT role FROM users WHERE id = $1"#,
        uid
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "User not found"))?;

    if user.role.as_deref() != Some("admin") {
        return Err(err(StatusCode::FORBIDDEN, "Admin access required"));
    }

    Ok(user_id)
}

// ============ ENDPOINTS ============

pub async fn list_users(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let users = sqlx::query(
        r#"SELECT id, username, email, role, security_score, is_active, two_factor_enabled, created_at,
           (SELECT COUNT(*) FROM scan_history WHERE user_id = users.id) as scan_count
           FROM users ORDER BY created_at DESC LIMIT 100"#,
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let users_json = crate::utils::response::rows_to_json(&users);

    let total_users = users_json.len();
    let active_users = users_json
        .iter()
        .filter(|u| u["is_active"].as_bool().unwrap_or(false))
        .count();
    let admins = users_json
        .iter()
        .filter(|u| u["role"].as_str() == Some("admin"))
        .count();

    Ok(ok(json!({
        "users": users_json,
        "stats": {
            "total": total_users,
            "active": active_users,
            "admins": admins
        }
    })))
}

pub async fn update_user(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid user ID"))?;

    if let Some(role) = &req.role {
        if !["user", "admin", "moderator"].contains(&role.as_str()) {
            return Err(err(StatusCode::BAD_REQUEST, "Invalid role"));
        }
        sqlx::query!("UPDATE users SET role = $1, updated_at = NOW() WHERE id = $2", role, uid)
            .execute(&state.db).await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Update failed: {}", e)))?;
    }

    if let Some(active) = req.is_active {
        sqlx::query!("UPDATE users SET is_active = $1, updated_at = NOW() WHERE id = $2", active, uid)
            .execute(&state.db).await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Update failed: {}", e)))?;
    }

    if let Some(score) = req.security_score {
        sqlx::query!("UPDATE users SET security_score = $1, updated_at = NOW() WHERE id = $2", score, uid)
            .execute(&state.db).await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Update failed: {}", e)))?;
    }

    Ok(ok(json!({ "message": "User updated successfully" })))
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let admin_id = require_admin(&state, &headers).await?;

    if admin_id == user_id {
        return Err(err(StatusCode::BAD_REQUEST, "Cannot delete yourself"));
    }

    let uid = uuid::Uuid::parse_str(&user_id)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid user ID"))?;

    sqlx::query!("UPDATE users SET is_active = FALSE, updated_at = NOW() WHERE id = $1", uid)
        .execute(&state.db).await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Delete failed: {}", e)))?;

    // Revoke all sessions
    sqlx::query!("DELETE FROM sessions WHERE user_id = $1", uid)
        .execute(&state.db).await.ok();

    Ok(ok(json!({ "message": "User deactivated successfully" })))
}

pub async fn threat_monitor(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    // Recent fraud scans
    let recent_scans = sqlx::query(
        r#"SELECT scan_type, risk_score, classification, is_suspicious, created_at
           FROM fraud_scans ORDER BY created_at DESC LIMIT 20"#,
    )
    .fetch_all(&state.db).await.unwrap_or_default();

    // Recent URL scans
    let recent_urls = sqlx::query(
        r#"SELECT url, risk_score, is_malicious, scanned_at
           FROM url_scans WHERE is_malicious = TRUE ORDER BY scanned_at DESC LIMIT 20"#,
    )
    .fetch_all(&state.db).await.unwrap_or_default();

    // Active network alerts
    let active_alerts = sqlx::query(
        r#"SELECT alert_type, severity, description, source_ip, created_at
           FROM network_alerts WHERE is_resolved = FALSE ORDER BY created_at DESC LIMIT 20"#,
    )
    .fetch_all(&state.db).await.unwrap_or_default();

    // Threat stats
    let threats_24h: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) FROM fraud_scans WHERE is_suspicious = TRUE AND created_at > NOW() - INTERVAL '24 hours'"#
    ).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    Ok(ok(json!({
        "recent_fraud_scans": crate::utils::response::rows_to_json(&recent_scans),
        "malicious_urls": crate::utils::response::rows_to_json(&recent_urls),
        "active_alerts": crate::utils::response::rows_to_json(&active_alerts),
        "threats_last_24h": threats_24h,
        "monitoring_active": true
    })))
}

pub async fn list_reports(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let reports = sqlx::query(
        r#"SELECT r.id, r.report_type, r.title, r.status, r.priority, r.created_at, u.username
           FROM reports r LEFT JOIN users u ON r.user_id = u.id
           ORDER BY r.created_at DESC LIMIT 100"#,
    )
    .fetch_all(&state.db).await.unwrap_or_default();

    let reports_json = crate::utils::response::rows_to_json(&reports);

    let pending = reports_json
        .iter()
        .filter(|r| r["status"].as_str() == Some("pending"))
        .count();
    let investigating = reports_json
        .iter()
        .filter(|r| r["status"].as_str() == Some("investigating"))
        .count();
    let resolved = reports_json
        .iter()
        .filter(|r| r["status"].as_str() == Some("resolved"))
        .count();

    Ok(ok(json!({
        "reports": reports_json,
        "stats": {
            "total": reports_json.len(),
            "pending": pending,
            "investigating": investigating,
            "resolved": resolved
        }
    })))
}

pub async fn get_analytics(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    // User stats
    let total_users: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM users"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let active_users: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM users WHERE is_active = TRUE"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let new_users_7d: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM users WHERE created_at > NOW() - INTERVAL '7 days'"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    // Scan stats
    let total_scans: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM scan_history"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let scans_24h: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM scan_history WHERE created_at > NOW() - INTERVAL '24 hours'"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let malicious_found: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM scan_history WHERE risk_score >= 50"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    // Fraud stats
    let fraud_24h: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM fraud_scans WHERE is_suspicious = TRUE AND created_at > NOW() - INTERVAL '24 hours'"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let avg_risk: Option<f64> = sqlx::query_scalar!(r#"SELECT AVG(risk_score)::float FROM fraud_scans WHERE created_at > NOW() - INTERVAL '24 hours'"#).fetch_one(&state.db).await.ok().flatten();

    // Report stats
    let total_reports: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM reports"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    // Threat intel stats
    let threat_entries: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM threat_intel_entries"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    // Learning stats
    let total_enrollments: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM enrollments"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);
    let completed_courses: i64 = sqlx::query_scalar!(r#"SELECT COUNT(*) FROM enrollments WHERE completed = TRUE"#).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    Ok(ok(json!({
        "users": {
            "total": total_users,
            "active": active_users,
            "new_7d": new_users_7d
        },
        "scans": {
            "total": total_scans,
            "last_24h": scans_24h,
            "malicious_found": malicious_found
        },
        "fraud": {
            "detected_24h": fraud_24h,
            "average_risk_score": avg_risk.map(|a| (a * 10.0).round() / 10.0)
        },
        "reports": {
            "total": total_reports
        },
        "threat_intel": {
            "total_entries": threat_entries
        },
        "learning": {
            "total_enrollments": total_enrollments,
            "completed": completed_courses
        }
    })))
}

pub async fn threat_statistics(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    // Fraud by type
    let fraud_by_type = sqlx::query(
        r#"SELECT classification, COUNT(*) as count, AVG(risk_score)::float as avg_score
           FROM fraud_scans GROUP BY classification ORDER BY count DESC"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    // URL scans by risk
    let url_by_risk = sqlx::query(
        r#"SELECT CASE
           WHEN risk_score >= 70 THEN 'critical'
           WHEN risk_score >= 50 THEN 'high'
           WHEN risk_score >= 30 THEN 'medium'
           ELSE 'low' END as risk_level,
           COUNT(*) as count
           FROM url_scans GROUP BY 1 ORDER BY count DESC"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    // Threat intel by type
    let threat_by_type = sqlx::query(
        r#"SELECT entry_type, threat_level, COUNT(*) as count
           FROM threat_intel_entries GROUP BY entry_type, threat_level ORDER BY count DESC"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    // Scans over time (last 7 days)
    let daily_scans = sqlx::query(
        r#"SELECT DATE(created_at) as date, COUNT(*) as count
           FROM scan_history WHERE created_at > NOW() - INTERVAL '7 days'
           GROUP BY DATE(created_at) ORDER BY date"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    Ok(ok(json!({
        "fraud_by_type": crate::utils::response::rows_to_json(&fraud_by_type),
        "url_by_risk_level": crate::utils::response::rows_to_json(&url_by_risk),
        "threat_intel_breakdown": crate::utils::response::rows_to_json(&threat_by_type),
        "daily_scans": crate::utils::response::rows_to_json(&daily_scans)
    })))
}

pub async fn get_alerts(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let alerts = sqlx::query(
        r#"SELECT n.id, n.alert_type, n.severity, n.description, n.source_ip, n.is_resolved, n.created_at, u.username
           FROM network_alerts n LEFT JOIN users u ON n.user_id = u.id
           ORDER BY n.created_at DESC LIMIT 100"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    let alerts_json = crate::utils::response::rows_to_json(&alerts);

    let unresolved = alerts_json
        .iter()
        .filter(|a| !a["is_resolved"].as_bool().unwrap_or(false))
        .count();
    let critical = alerts_json
        .iter()
        .filter(|a| a["severity"].as_str() == Some("critical"))
        .count();

    Ok(ok(json!({
        "alerts": alerts_json,
        "stats": {
            "total": alerts_json.len(),
            "unresolved": unresolved,
            "critical": critical
        }
    })))
}

pub async fn get_audit_logs(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let logs = sqlx::query(
        r#"SELECT a.id, a.action, a.resource_type, a.resource_id, a.ip_address, a.created_at, u.username
           FROM audit_logs a LEFT JOIN users u ON a.user_id = u.id
           ORDER BY a.created_at DESC LIMIT 200"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    let action_counts = sqlx::query(
        r#"SELECT action, COUNT(*) as count FROM audit_logs GROUP BY action ORDER BY count DESC LIMIT 20"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    Ok(ok(json!({
        "logs": crate::utils::response::rows_to_json(&logs),
        "action_summary": crate::utils::response::rows_to_json(&action_counts),
        "total": logs.len()
    })))
}

pub async fn system_activity(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&state, &headers).await?;

    let active_sessions: i64 = sqlx::query_scalar!(
        r#"SELECT COUNT(*) FROM sessions WHERE expires_at > NOW()"#
    ).fetch_one(&state.db).await.unwrap_or(Some(0)).unwrap_or(0);

    let recent_logins = sqlx::query(
        r#"SELECT u.username, a.created_at FROM audit_logs a
           JOIN users u ON a.user_id = u.id
           WHERE a.action = 'login'
           ORDER BY a.created_at DESC LIMIT 20"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    let db_size = sqlx::query_scalar!(
        r#"SELECT pg_size_pretty(pg_database_size(current_database()))"#
    ).fetch_one(&state.db).await.unwrap_or_default();

    let table_counts = sqlx::query(
        r#"SELECT relname as table_name, n_live_tup as row_count
           FROM pg_stat_user_tables ORDER BY n_live_tup DESC LIMIT 20"#,
    ).fetch_all(&state.db).await.unwrap_or_default();

    Ok(ok(json!({
        "active_sessions": active_sessions,
        "recent_logins": crate::utils::response::rows_to_json(&recent_logins),
        "database_size": db_size,
        "table_stats": crate::utils::response::rows_to_json(&table_counts),
        "system_status": "operational"
    })))
}
