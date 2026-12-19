use axum::http::{HeaderMap, StatusCode};
use crate::utils::response::{err, Json};

pub fn extract_user_id(headers: &HeaderMap, jwt_secret: &str) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Missing authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Invalid authorization format"))?;

    let claims = crate::utils::crypto::verify_jwt(token, jwt_secret)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid or expired token"))?;

    Ok(claims.sub)
}

/// Optional auth: returns the user's UUID when a valid Bearer token is present,
/// `None` otherwise. Used by scan endpoints that stay public but attribute
/// results to the user when logged in.
pub fn optional_user_id(headers: &HeaderMap, jwt_secret: &str) -> Option<uuid::Uuid> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;
    let claims = crate::utils::crypto::verify_jwt(token, jwt_secret).ok()?;
    uuid::Uuid::parse_str(&claims.sub).ok()
}

pub fn extract_user_role(headers: &HeaderMap, jwt_secret: &str) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Missing authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Invalid authorization format"))?;

    let claims = crate::utils::crypto::verify_jwt(token, jwt_secret)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Invalid or expired token"))?;

    Ok(claims.role)
}
