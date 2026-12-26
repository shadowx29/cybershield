pub mod routes;
pub mod models;
pub mod services;
pub mod middleware;
pub mod utils;
pub mod license;

use axum::{
    routing::{get, post, put, delete},
    Router,
    extract::DefaultBodyLimit,
};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
    compression::CompressionLayer,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub jwt_secret: String,
}

// ============ RATE LIMITING ============

/// Per-client rate limiting: strict limit on auth endpoints, generous limit on
/// the rest of the API. Keyed by client IP (X-Forwarded-For when proxied).
async fn rate_limit_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use crate::utils::response::Json;

    let path = req.uri().path().to_string();

    // Trust X-Forwarded-For ONLY from a private/loopback peer (the reverse
    // proxy); a public client cannot spoof its way out of the rate limit.
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let proxy_peer = peer_ip.map(|ip| match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6.is_loopback(),
    }).unwrap_or(false);
    let client_ip = if proxy_peer {
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
    } else { None }
        .or_else(|| peer_ip.map(|ip| ip.to_string()))
        .unwrap_or_else(|| "unknown".to_string());

    let limiter = if path.starts_with("/api/auth") {
        &*crate::middleware::rate_limit::AUTH_RATE_LIMITER
    } else {
        &*crate::middleware::rate_limit::API_RATE_LIMITER
    };

    if limiter.is_allowed(&client_ip) {
        next.run(req).await
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": true,
                "message": "Rate limit exceeded. Please try again later.",
                "retry_after_secs": 60
            })),
        )
            .into_response()
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let origins = std::env::var("CORS_ORIGINS").unwrap_or_else(|_| {
        "https://localhost,https://localhost:3000,http://localhost:5173".into()
    });
    let allowed: Vec<axum::http::HeaderValue> = origins
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed))
        .allow_methods([
            axum::http::Method::GET, axum::http::Method::POST,
            axum::http::Method::PUT, axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderName::from_static("x-requested-with"),
        ])
        .allow_credentials(true);

    Router::new()
        // Health check
        .route("/health", get(routes::health::health_check))
        .route("/", get(routes::health::index))
        .route("/api/license", get(routes::health::license_status))

        // ===== 14. Advanced User Dashboard (Auth) =====
        .route("/api/auth/register", post(routes::auth::register))
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/verify-2fa", post(routes::auth::verify_2fa))
        .route("/api/auth/2fa/setup", post(routes::auth::setup_2fa))
        .route("/api/auth/2fa/enable", post(routes::auth::enable_2fa))
        .route("/api/auth/2fa/disable", post(routes::auth::disable_2fa))
        .route("/api/auth/profile", get(routes::auth::get_profile))
        .route("/api/auth/profile", put(routes::auth::update_profile))
        .route("/api/auth/sessions", get(routes::auth::get_sessions))
        .route("/api/auth/sessions/:id", delete(routes::auth::revoke_session))
        .route("/api/auth/security-score", get(routes::auth::security_score))
        .route("/api/v1/dashboard", get(routes::auth::get_user_dashboard))

        // ===== 1. AI-Powered Fraud Detection =====
        .route("/api/v1/fraud/analyze", post(routes::fraud::analyze_message))
        .route("/api/v1/fraud/classify", post(routes::fraud::classify_scam))
        .route("/api/v1/fraud/sms", post(routes::fraud::detect_sms_scam))
        .route("/api/v1/fraud/whatsapp", post(routes::fraud::analyze_whatsapp))
        .route("/api/v1/fraud/email", post(routes::fraud::detect_email_phishing))
        .route("/api/v1/fraud/job-offer", post(routes::fraud::detect_fake_job))
        .route("/api/v1/fraud/investment", post(routes::fraud::detect_investment_scam))
        .route("/api/v1/fraud/lottery", post(routes::fraud::detect_lottery_scam))
        .route("/api/v1/fraud/digital-arrest", post(routes::fraud::detect_digital_arrest))
        .route("/api/v1/fraud/social-engineering", post(routes::fraud::detect_social_engineering))
        .route("/api/v1/fraud/history", get(routes::fraud::get_scan_history))

        // ===== 2. Advanced URL Security Scanner =====
        .route("/api/v1/url/scan", post(routes::url_scanner::scan_url))
        .route("/api/v1/url/batch", post(routes::url_scanner::batch_scan))
        .route("/api/v1/url/domain-age", post(routes::url_scanner::check_domain_age))
        .route("/api/v1/url/ssl", post(routes::url_scanner::check_ssl))
        .route("/api/v1/url/dns", post(routes::url_scanner::check_dns))
        .route("/api/v1/url/redirect", post(routes::url_scanner::analyze_redirects))
        .route("/api/v1/url/shortener", post(routes::url_scanner::analyze_shortener))
        .route("/api/v1/url/lookalike", post(routes::url_scanner::detect_lookalike))
        .route("/api/v1/url/history", get(routes::url_scanner::get_history))

        // ===== 3. Android APK Security Scanner =====
        .route("/api/v1/apk/scan", post(routes::apk_scanner::scan_apk))
        .route("/api/v1/apk/permissions", post(routes::apk_scanner::analyze_permissions))
        .route("/api/v1/apk/manifest", post(routes::apk_scanner::analyze_manifest))
        .route("/api/v1/apk/signature", post(routes::apk_scanner::analyze_signature))
        .route("/api/v1/apk/secrets", post(routes::apk_scanner::detect_secrets))
        .route("/api/v1/apk/history", get(routes::apk_scanner::get_history))

        // ===== 4. QR Code Security Scanner =====
        .route("/api/v1/qr/scan", post(routes::qr_scanner::scan_qr))
        .route("/api/v1/qr/analyze", post(routes::qr_scanner::analyze_qr_content))
        .route("/api/v1/qr/payment-check", post(routes::qr_scanner::check_payment_qr))
        .route("/api/v1/qr/history", get(routes::qr_scanner::get_history))

        // ===== 5. UPI & Payment Fraud Detection =====
        .route("/api/v1/payment/analyze", post(routes::payment_fraud::analyze_payment))
        .route("/api/v1/payment/upi-check", post(routes::payment_fraud::check_upi_id))
        .route("/api/v1/payment/screenshot", post(routes::payment_fraud::detect_fake_screenshot))
        .route("/api/v1/payment/collect-request", post(routes::payment_fraud::analyze_collect_request))
        .route("/api/v1/payment/report-suspicious", post(routes::payment_fraud::report_suspicious))

        // ===== 6. Digital Arrest Protection =====
        .route("/api/v1/digital-arrest/analyze", post(routes::digital_arrest::analyze_message))
        .route("/api/v1/digital-arrest/check-authority", post(routes::digital_arrest::check_fake_authority))
        .route("/api/v1/digital-arrest/check-notice", post(routes::digital_arrest::check_fake_notice))
        .route("/api/v1/digital-arrest/check-call", post(routes::digital_arrest::analyze_suspicious_call))

        // ===== 7. Cyber Threat Intelligence =====
        .route("/api/v1/threat-intel/ip", post(routes::threat_intel::lookup_ip))
        .route("/api/v1/threat-intel/domain", post(routes::threat_intel::lookup_domain))
        .route("/api/v1/threat-intel/hash", post(routes::threat_intel::lookup_hash))
        .route("/api/v1/threat-intel/phishing-db", post(routes::threat_intel::check_phishing_db))
        .route("/api/v1/threat-intel/feeds", get(routes::threat_intel::get_feeds))
        .route("/api/v1/threat-intel/history", get(routes::threat_intel::get_history))
        .route("/api/v1/threat-intel/dashboard", get(routes::threat_intel::get_dashboard))

        // ===== 8. Network Security Monitoring =====
        .route("/api/v1/network/analyze", post(routes::network_monitor::analyze_traffic))
        .route("/api/v1/network/suspicious-connections", get(routes::network_monitor::suspicious_connections))
        .route("/api/v1/network/port-scan-detect", post(routes::network_monitor::detect_port_scan))
        .route("/api/v1/network/dns-anomaly", post(routes::network_monitor::detect_dns_anomaly))
        .route("/api/v1/network/devices", get(routes::network_monitor::unknown_devices))
        .route("/api/v1/network/ip-analysis", post(routes::network_monitor::analyze_ip))
        .route("/api/v1/network/alerts", get(routes::network_monitor::get_alerts))

        // ===== 9. Digital Forensics =====
        .route("/api/v1/forensics/file-analyze", post(routes::forensics::analyze_file))
        .route("/api/v1/forensics/hash", post(routes::forensics::generate_hash))
        .route("/api/v1/forensics/verify-hash", post(routes::forensics::verify_hash))
        .route("/api/v1/forensics/evidence", post(routes::forensics::add_evidence))
        .route("/api/v1/forensics/evidence/:id", get(routes::forensics::get_evidence))
        .route("/api/v1/forensics/timeline/:incident_id", get(routes::forensics::get_timeline))
        .route("/api/v1/forensics/report/:incident_id", get(routes::forensics::generate_report))

        // ===== 10. Browser Security Extension API =====
        .route("/api/v1/browser/check-url", post(routes::browser_ext::check_url))
        .route("/api/v1/browser/reputation", post(routes::browser_ext::check_reputation))
        .route("/api/v1/browser/safe-browsing", post(routes::browser_ext::safe_browsing_check))
        .route("/api/v1/browser/report", post(routes::browser_ext::report_site))

        // ===== 11. AI Screenshot & Voice Analysis =====
        .route("/api/v1/ai-analysis/screenshot", post(routes::ai_analysis::analyze_screenshot))
        .route("/api/v1/ai-analysis/ocr", post(routes::ai_analysis::extract_text))
        .route("/api/v1/ai-analysis/voice", post(routes::ai_analysis::analyze_voice))
        .route("/api/v1/ai-analysis/multilingual", post(routes::ai_analysis::multilingual_check))

        // ===== 12. Cybercrime Reporting =====
        .route("/api/v1/report/incident", post(routes::reporting::report_incident))
        .route("/api/v1/report/evidence", post(routes::reporting::upload_evidence))
        .route("/api/v1/report/website", post(routes::reporting::report_website))
        .route("/api/v1/report/financial", post(routes::reporting::report_financial_fraud))
        .route("/api/v1/report/:id", get(routes::reporting::get_report))
        .route("/api/v1/report/:id/status", put(routes::reporting::update_status))
        .route("/api/v1/report/:id/pdf", get(routes::reporting::generate_pdf))
        .route("/api/v1/report/guidance", get(routes::reporting::indian_guidance))

        // ===== 13. Cybersecurity Learning Centre =====
        .route("/api/v1/learning/courses", get(routes::learning::list_courses))
        .route("/api/v1/learning/course/:id", get(routes::learning::get_course))
        .route("/api/v1/learning/enroll", post(routes::learning::enroll))
        .route("/api/v1/learning/progress", get(routes::learning::get_progress))
        .route("/api/v1/learning/quiz/:course_id", get(routes::learning::get_quiz))
        .route("/api/v1/learning/quiz/:course_id/submit", post(routes::learning::submit_quiz))
        .route("/api/v1/learning/ctf", get(routes::learning::list_ctf))
        .route("/api/v1/learning/ctf/:id", post(routes::learning::solve_ctf))
        .route("/api/v1/learning/certificate/:course_id", get(routes::learning::get_certificate))

        // ===== 15. Admin / SOC Dashboard =====
        .route("/api/v1/admin/users", get(routes::admin::list_users))
        .route("/api/v1/admin/users/:id", put(routes::admin::update_user))
        .route("/api/v1/admin/users/:id", delete(routes::admin::delete_user))
        .route("/api/v1/admin/threat-monitor", get(routes::admin::threat_monitor))
        .route("/api/v1/admin/reports", get(routes::admin::list_reports))
        .route("/api/v1/admin/analytics", get(routes::admin::get_analytics))
        .route("/api/v1/admin/threat-stats", get(routes::admin::threat_statistics))
        .route("/api/v1/admin/alerts", get(routes::admin::get_alerts))
        .route("/api/v1/admin/audit-logs", get(routes::admin::get_audit_logs))
        .route("/api/v1/admin/system-activity", get(routes::admin::system_activity))

        // WebSocket for real-time alerts
        .route("/api/v1/ws/alerts", get(routes::ws::ws_handler))

        .layer(axum::middleware::from_fn(rate_limit_middleware))
        .layer(axum::middleware::from_fn(crate::license::license_middleware))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(CompressionLayer::new())
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024)) // 100MB max body
        .with_state(state)
}
