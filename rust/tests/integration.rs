//! Integration tests for the CyberShield AI backend.
//!
//! These tests spawn the real axum router on an ephemeral port and talk to it
//! over HTTP. They require a live PostgreSQL (DATABASE_URL) — the same one the
//! app uses — because the handlers are backed by real queries.
//!
//! Run with:
//!   DATABASE_URL=postgres://... cargo test --test integration

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Once;

/// Raise rate limits for the test process (must run before any request, since
/// the limiters initialize lazily on first use).
fn relax_rate_limits() {
    static START: Once = Once::new();
    START.call_once(|| {
        std::env::set_var("RATE_LIMIT_AUTH", "10000");
        std::env::set_var("RATE_LIMIT_API", "100000");
    });
}

/// Spawn the app on an ephemeral port; returns the base URL.
async fn spawn_app() -> String {
    relax_rate_limits();

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for tests");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("failed to connect to test database");

    let state = Arc::new(cybershield_rust::AppState {
        db: pool,
        jwt_secret: "integration-test-secret".into(),
    });

    let app = cybershield_rust::build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("server failed");
    });

    format!("http://{}", addr)
}

fn unique_username(prefix: &str) -> String {
    format!("{}_{}", prefix, &uuid::Uuid::new_v4().to_string()[..8])
}

async fn register(base: &str, username: &str, password: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{}/api/auth/register", base))
        .json(&serde_json::json!({
            "username": username,
            "email": format!("{}@test.local", username),
            "password": password
        }))
        .send()
        .await
        .unwrap()
}

async fn login(base: &str, username: &str, password: &str, totp_code: Option<&str>) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{}/api/auth/login", base))
        .json(&serde_json::json!({
            "username_or_email": username,
            "password": password,
            "totp_code": totp_code
        }))
        .send()
        .await
        .unwrap()
}

// ============ 1. Health ============

#[tokio::test]
async fn health_check_returns_ok() {
    let base = spawn_app().await;
    let resp = reqwest::get(format!("{}/health", base)).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "healthy");
}

// ============ 2. Auth flow ============

#[tokio::test]
async fn register_login_and_profile_flow() {
    let base = spawn_app().await;
    let username = unique_username("ituser");
    let password = "S3cure!pass";

    let resp = register(&base, &username, password).await;
    assert_eq!(resp.status(), 201.min(resp.status().as_u16()).max(resp.status().as_u16())); // 200/201 both fine
    assert!(resp.status().is_success(), "register should succeed: {:?}", resp.status());

    let resp = login(&base, &username, password, None).await;
    assert!(resp.status().is_success(), "login should succeed");
    let body: serde_json::Value = resp.json().await.unwrap();
    let token = body["token"].as_str().expect("login must return a token").to_string();

    let profile = reqwest::Client::new()
        .get(format!("{}/api/auth/profile", base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(profile.status(), 200);
    let profile: serde_json::Value = profile.json().await.unwrap();
    assert_eq!(profile["user"]["username"], username);

    // Wrong password must fail
    let bad = login(&base, &username, "wrong-password", None).await;
    assert_eq!(bad.status(), 401);
}

#[tokio::test]
async fn protected_routes_require_token() {
    let base = spawn_app().await;

    let no_auth = reqwest::get(format!("{}/api/auth/profile", base)).await.unwrap();
    assert_eq!(no_auth.status(), 401);

    let garbage = reqwest::Client::new()
        .get(format!("{}/api/auth/profile", base))
        .bearer_auth("not.a.valid.token")
        .send()
        .await
        .unwrap();
    assert_eq!(garbage.status(), 401);
}

// ============ 3. Two-factor authentication (TOTP) ============

#[tokio::test]
async fn two_factor_full_flow() {
    let base = spawn_app().await;
    let username = unique_username("it2fa");
    let password = "S3cure!pass";

    register(&base, &username, password).await;
    let login_resp = login(&base, &username, password, None).await;
    assert!(login_resp.status().is_success());
    let body: serde_json::Value = login_resp.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    let client = reqwest::Client::new();

    // Setup: generate secret + otpauth URL
    let setup = client
        .post(format!("{}/api/auth/2fa/setup", base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(setup.status(), 200, "2fa setup should succeed");
    let setup: serde_json::Value = setup.json().await.unwrap();
    let secret = setup["secret"].as_str().expect("secret returned").to_string();
    assert!(setup["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"));

    // Compute a valid code locally with totp-rs
    let totp = totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(&secret).unwrap())
        .with_account_name(username.as_str())
        .with_issuer(Some("CyberShield AI"))
        .build()
        .unwrap();
    let code = totp.generate_current().to_string();

    // Enable with the valid code
    let enable = client
        .post(format!("{}/api/auth/2fa/enable", base))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(enable.status(), 200, "enable should succeed with valid code");
    let enable: serde_json::Value = enable.json().await.unwrap();
    assert_eq!(enable["enabled"], true);

    // Enable with a bogus code must fail
    // (re-setup first is not possible while enabled; covered by login tests below)

    // Login WITHOUT a code must now be rejected
    let no_code = login(&base, &username, password, None).await;
    assert_eq!(no_code.status(), 401, "2FA enabled -> login without code must fail");
    let no_code: serde_json::Value = no_code.json().await.unwrap();
    assert_eq!(no_code["requires_2fa"], true);

    // Login with a bogus code must fail
    let bad_code = login(&base, &username, password, Some("000000")).await;
    assert_eq!(bad_code.status(), 401);

    // Login with a valid code must succeed
    let fresh_code = totp.generate_current().to_string();
    let good = login(&base, &username, password, Some(&fresh_code)).await;
    assert!(good.status().is_success(), "login with valid TOTP code must succeed");

    // Disable with valid code
    let fresh_code = totp.generate_current().to_string();
    let disable = client
        .post(format!("{}/api/auth/2fa/disable", base))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "code": fresh_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(disable.status(), 200, "disable should succeed");

    // After disable, login without code works again
    let after = login(&base, &username, password, None).await;
    assert!(after.status().is_success(), "login without code after disable");
}

// ============ 4. Fraud detection engine ============

#[tokio::test]
async fn fraud_analyze_returns_score_and_explanations() {
    let base = spawn_app().await;

    let resp = reqwest::Client::new()
        .post(format!("{}/api/v1/fraud/analyze", base))
        .json(&serde_json::json!({
            "message": "URGENT! Send money immediately to avoid account suspension. UPI: 9876543210@okaxis"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    let score = body["risk_score"].as_i64().expect("risk_score must be a number");
    assert!((0..=100).contains(&score), "score {} must be within 0-100", score);
    assert!(body["explanation"].as_array().map(|a| !a.is_empty()).unwrap_or(false),
        "a suspicious message must produce explanations");
    assert!(body["categories"].as_array().is_some());
}

#[tokio::test]
async fn digital_arrest_scam_is_detected() {
    let base = spawn_app().await;

    let resp = reqwest::Client::new()
        .post(format!("{}/api/v1/digital-arrest/analyze", base))
        .json(&serde_json::json!({
            "text": "You are under digital arrest by CBI. Share your OTP immediately or your account will be frozen."
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(body["is_scam"], true, "digital arrest message must be flagged: {}", body);
    let score = body["risk_score"].as_i64().unwrap();
    assert!(score >= 40, "expected high risk score, got {}", score);
    assert!(body["indicators"].as_array().map(|a| !a.is_empty()).unwrap_or(false));
}

// ============ 5. URL scanner ============

#[tokio::test]
async fn url_scan_flags_suspicious_url() {
    let base = spawn_app().await;

    let resp = reqwest::Client::new()
        .post(format!("{}/api/v1/url/scan", base))
        .json(&serde_json::json!({ "url": "http://free-bank-login.tk/verify" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    let score = body["risk_score"].as_i64().unwrap();
    assert!((0..=100).contains(&score));
    assert!(score >= 30, "http + .tk + login keywords should score >=30, got {}", score);
    assert!(body["categories"].as_array().map(|a| a.len() >= 2).unwrap_or(false));
}

// ============ 6. Admin access control ============

#[tokio::test]
async fn admin_endpoints_reject_normal_users_and_anonymous() {
    let base = spawn_app().await;
    let username = unique_username("itnorm");

    register(&base, &username, "S3cure!pass").await;
    let login_resp = login(&base, &username, "S3cure!pass", None).await;
    let body: serde_json::Value = login_resp.json().await.unwrap();
    let token = body["token"].as_str().unwrap();

    // Anonymous -> 401
    let anon = reqwest::get(format!("{}/api/v1/admin/analytics", base)).await.unwrap();
    assert_eq!(anon.status(), 401);

    // Normal user -> 403
    let user = reqwest::Client::new()
        .get(format!("{}/api/v1/admin/analytics", base))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(user.status(), 403, "normal user must not access admin analytics");
}

// ============ 7. PDF report generation ============

#[tokio::test]
async fn report_pdf_returns_real_pdf_bytes() {
    let base = spawn_app().await;
    let username = unique_username("itpdf");
    let password = "S3cure!pass";

    register(&base, &username, password).await;
    let login_resp = login(&base, &username, password, None).await;
    let body: serde_json::Value = login_resp.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    let client = reqwest::Client::new();

    // Create a report
    let report = client
        .post(format!("{}/api/v1/report/incident", base))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "report_type": "fraud",
            "title": "Integration test incident",
            "description": "Test description for PDF generation",
            "severity": "medium"
        }))
        .send()
        .await
        .unwrap();
    assert!(report.status().is_success());
    let report: serde_json::Value = report.json().await.unwrap();
    let report_id = report["report_id"].as_str().unwrap();

    // Download the PDF
    let pdf = client
        .get(format!("{}/api/v1/report/{}/pdf", base, report_id))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(pdf.status(), 200);
    let content_type = pdf.headers().get("content-type").unwrap().to_str().unwrap().to_string();
    assert!(content_type.contains("application/pdf"), "got content-type {}", content_type);

    let bytes = pdf.bytes().await.unwrap();
    assert!(bytes.len() > 500, "PDF should have substance, got {} bytes", bytes.len());
    let magic = &bytes[..5.min(bytes.len())];
    assert_eq!(magic, b"%PDF-", "response must start with the PDF magic number");
}
