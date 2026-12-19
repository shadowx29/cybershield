use axum::{extract::State, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct ScanUrlRequest {
    pub url: String,
}

#[derive(Deserialize)]
pub struct BatchScanRequest {
    pub urls: Vec<String>,
}

#[derive(Deserialize)]
pub struct DomainRequest {
    pub domain: String,
}

// ============ URL SCANNING ENGINE ============

pub fn is_shortener(url: &str) -> Option<&'static str> {
    let shorteners = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "shorte.st", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
        "bl.ink", "lnkd.in", "youtu.be", "amzn.to", "s.id", "v.gd",
    ];
    shorteners.iter().find(|s| url.contains(**s)).copied()
}

fn check_suspicious_tlds(url: &str) -> Vec<String> {
    let suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".win", ".bid", ".trade", ".date", ".review", ".stream", ".racing"];
    suspicious_tlds.iter()
        .filter(|tld| url.ends_with(**tld) || url.contains(&format!("{}/", **tld)))
        .map(|t| t.to_string())
        .collect()
}

fn check_ip_url(url: &str) -> bool {
    // Check if URL uses raw IP instead of domain
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = after_scheme.split('/').next().unwrap_or("");
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return true;
    }
    false
}

pub fn analyze_url_risk(url: &str) -> (i32, Vec<String>, Vec<String>) {
    let mut score: i32 = 0;
    let mut categories: Vec<String> = Vec::new();
    let mut explanations: Vec<String> = Vec::new();
    let lower = url.to_lowercase();

    // Check 1: HTTP instead of HTTPS
    if lower.starts_with("http://") {
        score += 15;
        categories.push("insecure_protocol".into());
        explanations.push("Uses HTTP instead of HTTPS (+15)".into());
    }

    // Check 2: IP address as host
    if check_ip_url(url) {
        score += 25;
        categories.push("ip_url".into());
        explanations.push("Uses IP address instead of domain name (+25)".into());
    }

    // Check 3: URL shorteners
    if let Some(shortener) = is_shortener(url) {
        score += 20;
        categories.push("url_shortener".into());
        explanations.push(format!("Uses URL shortener {} which hides destination (+20)", shortener));
    }

    // Check 4: Suspicious TLDs
    let suspicious_tlds = check_suspicious_tlds(&lower);
    if !suspicious_tlds.is_empty() {
        score += 20;
        categories.push("suspicious_tld".into());
        explanations.push(format!("Uses suspicious TLD: {} (+20)", suspicious_tlds.join(", ")));
    }

    // Check 5: Subdomain tricks (e.g., google.com.evil.com)
    if lower.contains(".com.") || lower.contains(".org.") || lower.contains(".net.") {
        let after_scheme = lower.split("://").nth(1).unwrap_or(&lower);
        let host = after_scheme.split('/').next().unwrap_or("");
        if host.matches('.').count() > 2 {
            let parts: Vec<&str> = host.split('.').collect();
            // Check if a known domain appears in the middle
            let known_domains = ["google", "microsoft", "apple", "amazon", "facebook", "instagram", "whatsapp"];
            for kd in known_domains.iter() {
                if parts.contains(kd) && parts[parts.len()-1] != *kd && !parts.last().unwrap_or(&"").contains(kd) {
                    score += 30;
                    categories.push("lookalike_domain".into());
                    explanations.push(format!("Domain contains '{}' but is not actually that domain (+30)", kd));
                    break;
                }
            }
        }
    }

    // Check 6: Excessive subdomains
    let after_scheme = lower.split("://").nth(1).unwrap_or(&lower);
    let host = after_scheme.split('/').next().unwrap_or("");
    if host.matches('.').count() > 4 {
        score += 15;
        categories.push("excessive_subdomains".into());
        explanations.push("Excessive subdomains could indicate tunneling (+15)".into());
    }

    // Check 7: @ symbol in URL (can redirect)
    if lower.contains("@") {
        score += 25;
        categories.push("at_symbol".into());
        explanations.push("Contains @ symbol which can hide real destination (+25)".into());
    }

    // Check 8: Suspicious keywords in URL
    let suspicious_keywords = ["login", "verify", "secure", "account", "update", "confirm", "banking", "wallet", "password"];
    let found_keywords: Vec<&str> = suspicious_keywords.iter().filter(|k| lower.contains(**k)).copied().collect();
    if !found_keywords.is_empty() {
        score += 10;
        categories.push("suspicious_keywords".into());
        explanations.push(format!("Contains suspicious keywords: {} (+10)", found_keywords.join(", ")));
    }

    // Check 9: Punycode (internationalized domain)
    if lower.contains("xn--") {
        score += 30;
        categories.push("punycode".into());
        explanations.push("Uses punycode encoding which can mask homograph attacks (+30)".into());
    }

    // Check 10: Excessive URL length
    if url.len() > 200 {
        score += 10;
        categories.push("long_url".into());
        explanations.push("Unusually long URL (+10)".into());
    }

    // Check 11: Multiple redirects patterns
    if url.contains("redirect") || url.contains("return") || url.contains("next") || url.contains("goto") {
        score += 10;
        categories.push("redirect_params".into());
        explanations.push("URL contains redirect parameters (+10)".into());
    }

    // Check 12: Data URIs
    if lower.starts_with("data:") {
        score += 30;
        categories.push("data_uri".into());
        explanations.push("Uses data URI scheme (+30)".into());
    }

    (score.min(100), categories, explanations)
}

pub fn get_risk_level(score: i32) -> &'static str {
    match score {
        0..=15 => "safe",
        16..=35 => "low_risk",
        36..=55 => "medium_risk",
        56..=75 => "high_risk",
        76..=100 => "critical",
        _ => "unknown",
    }
}

pub fn get_risk_level_public(score: i32) -> &'static str {
    get_risk_level(score)
}

pub fn analyze_url_risk_public(url: &str) -> (i32, Vec<String>, Vec<String>) {
    analyze_url_risk(url)
}

// ============ ENDPOINTS ============

pub async fn scan_url(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ScanUrlRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (score, categories, explanations) = analyze_url_risk(&req.url);
    let risk_level = get_risk_level(score);
    let is_malicious = score >= 50;

    // Store scan
    let uid = crate::middleware::jwt::optional_user_id(&headers, &state.jwt_secret);
    let _ = sqlx::query(
        r#"INSERT INTO url_scans (url, risk_score, is_malicious, categories, details, user_id)
           VALUES ($1, $2, $3, $4, $5, $6)"#
    )
    .bind(&req.url)
    .bind(score)
    .bind(is_malicious)
    .bind(&categories)
    .bind(json!({ "explanations": explanations, "risk_level": risk_level }))
    .bind(uid)
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "url": req.url,
        "risk_score": score,
        "risk_level": risk_level,
        "is_malicious": is_malicious,
        "categories": categories,
        "explanation": explanations,
        "recommendation": if is_malicious {
            "🚫 Do NOT visit this URL. It shows multiple indicators of being malicious or fraudulent."
        } else if score >= 30 {
            "⚠️ Exercise caution. Some risk indicators detected. Verify the source before visiting."
        } else {
            "✅ URL appears safe based on static analysis."
        }
    })))
}

pub async fn batch_scan(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<BatchScanRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let results: Vec<Value> = req.urls.iter().map(|url| {
        let (score, categories, explanations) = analyze_url_risk(url);
        json!({
            "url": url,
            "risk_score": score,
            "risk_level": get_risk_level(score),
            "is_malicious": score >= 50,
            "categories": categories,
            "explanation": explanations
        })
    }).collect();

    let total = results.len();
    let malicious = results.iter().filter(|r| r["is_malicious"].as_bool().unwrap_or(false)).count();

    Ok(ok(json!({
        "total_scanned": total,
        "malicious_found": malicious,
        "results": results
    })))
}

pub async fn check_domain_age(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<DomainRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // Static analysis for domain age indicators
    let domain = req.domain.to_lowercase();
    let mut score = 0;
    let mut explanations: Vec<String> = vec![];

    // Check for suspicious patterns that indicate new/cheap domains
    if domain.contains(".tk") || domain.contains(".ml") || domain.contains(".ga") || domain.contains(".cf") {
        score += 30;
        explanations.push("Free TLD domains are commonly used for phishing (+30)".into());
    }
    if domain.chars().filter(|c| c.is_numeric()).count() > 3 {
        score += 15;
        explanations.push("Domain has excessive numbers (+15)".into());
    }
    if domain.contains("-") && domain.matches('-').count() > 3 {
        score += 10;
        explanations.push("Domain has multiple hyphens (+10)".into());
    }

    // Try to get actual domain age via RDAP (simplified)
    let whois_info = match reqwest::get(format!("https://rdap.org/domain/{}", req.domain)).await {
        Ok(resp) => resp.json::<serde_json::Value>().await.ok(),
        Err(_) => None,
    };

    let created_date = whois_info.as_ref()
        .and_then(|j| j["events"].as_array())
        .and_then(|events| events.iter()
            .find(|e| e["eventAction"] == "registration")
            .and_then(|e| e["eventDate"].as_str()))
        .map(|s| s.to_string());

    let age_indicators = json!({
        "domain": req.domain,
        "risk_score": score,
        "risk_level": get_risk_level(score),
        "whois_created": created_date,
        "explanation": explanations,
        "note": if created_date.is_some() {
            "Domain age retrieved from WHOIS/RDAP"
        } else {
            "WHOIS data unavailable — use with other checks"
        }
    });

    Ok(ok(age_indicators))
}

pub async fn check_ssl(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ScanUrlRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let url = &req.url;
    let mut score = 0;
    let mut explanations = vec![];

    let has_https = url.starts_with("https://");
    if !has_https {
        score += 25;
        explanations.push("URL does not use HTTPS (+25)".into());
    }

    // Try to connect and check SSL
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(false)
        .timeout(std::time::Duration::from_secs(10))
        .build();

    let ssl_info = match client {
        Ok(c) => {
            match c.head(url).send().await {
                Ok(resp) => {
                    let headers = resp.headers();
                    let hsts = headers.get("strict-transport-security").is_some();
                    let secure_cookies = headers.get("set-cookie")
                        .map(|c| c.to_str().unwrap_or("").contains("Secure"))
                        .unwrap_or(false);

                    if !hsts {
                        score += 10;
                        explanations.push("No HSTS header (+10)".into());
                    }

                    json!({
                        "reachable": true,
                        "status_code": resp.status().as_u16(),
                        "hsts": hsts,
                        "secure_cookies": secure_cookies
                    })
                }
                Err(e) => {
                    score += 15;
                    explanations.push(format!("Connection error: {} (+15)", e));
                    json!({ "reachable": false, "error": e.to_string() })
                }
            }
        }
        Err(e) => json!({ "error": e.to_string() })
    };

    Ok(ok(json!({
        "url": url,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "ssl_info": ssl_info,
        "explanation": explanations
    })))
}

pub async fn check_dns(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<DomainRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    use trust_dns_resolver::config::*;
    use trust_dns_resolver::Resolver;

    let mut explanations = vec![];
    let mut score = 0;

    let resolver = Resolver::new(ResolverConfig::default(), ResolverOpts::default());
    let resolver = match resolver {
        Ok(r) => r,
        Err(e) => return Ok(ok(json!({ "error": format!("DNS resolver error: {}", e) }))),
    };

    // A record lookup
    let a_records = resolver.lookup_ip(&req.domain);
    let ip_addresses: Vec<String> = match a_records {
        Ok(ips) => ips.iter().map(|ip| ip.to_string()).collect(),
        Err(e) => {
            score += 20;
            explanations.push(format!("No A record found: {} (+20)", e));
            vec![]
        }
    };

    // MX record check
    let mx_available = std::process::Command::new("dig")
        .args(&["+short", "MX", &req.domain])
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false);

    // NS record check
    let ns_records = std::process::Command::new("dig")
        .args(&["+short", "NS", &req.domain])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    // Check if IP is in known suspicious ranges
    let suspicious_ip_prefixes = ["45.", "185.", "103.", "198.51.100.", "203.0.113."];
    for ip in &ip_addresses {
        for prefix in suspicious_ip_prefixes {
            if ip.starts_with(prefix) {
                score += 10;
                explanations.push(format!("IP {} is in commonly abused range (+10)", ip));
                break;
            }
        }
    }

    Ok(ok(json!({
        "domain": req.domain,
        "ip_addresses": ip_addresses,
        "has_mx": mx_available,
        "nameservers": ns_records,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "explanation": explanations
    })))
}

pub async fn analyze_redirects(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ScanUrlRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(10))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_default();

    let mut score = 0;
    let mut explanations = vec![];
    let mut final_url = req.url.clone();

    let connection = match client.get(&req.url).send().await {
        Ok(resp) => {
            final_url = resp.url().to_string();
            let _redirect_count = resp.url().as_str().matches("redirect").count()
                + resp.url().as_str().matches("return").count();

            if final_url != req.url {
                score += 15;
                explanations.push(format!("URL redirects to: {} (+15)", final_url));

                // Check if redirect goes to different domain
                let original_domain = req.url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
                let final_domain = final_url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");

                if original_domain != final_domain {
                    score += 20;
                    explanations.push(format!("Redirects to different domain: {} -> {} (+20)", original_domain, final_domain));
                }
            }

            json!({
                "reachable": true,
                "final_url": final_url,
                "status_code": resp.status().as_u16(),
                "redirected": final_url != req.url
            })
        }
        Err(e) => {
            score += 25;
            explanations.push(format!("Cannot reach URL: {} (+25)", e));
            json!({ "reachable": false, "error": e.to_string() })
        }
    };

    Ok(ok(json!({
        "original_url": req.url,
        "final_url": final_url,
        "connection": connection,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "explanation": explanations
    })))
}

pub async fn analyze_shortener(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<ScanUrlRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let shortener = is_shortener(&req.url);
    let mut score = 0;
    let mut explanations = vec![];

    if let Some(s) = shortener {
        score += 20;
        explanations.push(format!("URL uses shortener: {} (+20)", s));

        // Try to resolve the short URL
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(10))
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_default();

        match client.get(&req.url).send().await {
            Ok(resp) => {
                let resolved = resp.url().to_string();
                let (dest_score, dest_cats, dest_expl) = analyze_url_risk(&resolved);
                score += dest_score / 2;
                explanations.push(format!("Resolves to: {}", resolved));
                explanations.extend(dest_expl);

                return Ok(ok(json!({
                    "short_url": req.url,
                    "resolved_url": resolved,
                    "shortener": s,
                    "risk_score": score.min(100),
                    "risk_level": get_risk_level(score),
                    "destination_categories": dest_cats,
                    "explanation": explanations
                })));
            }
            Err(e) => {
                score += 15;
                explanations.push(format!("Could not resolve short URL: {} (+15)", e));
            }
        }
    } else {
        explanations.push("URL is not a recognized shortener".into());
    }

    Ok(ok(json!({
        "short_url": req.url,
        "shortener": shortener,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "explanation": explanations
    })))
}

pub async fn detect_lookalike(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<DomainRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let domain = req.domain.to_lowercase();
    let mut score = 0;
    let mut explanations = vec![];
    let mut lookalike_detected = false;

    // Famous brands to check against
    let brands: &[(&str, &[&str])] = &[
        ("google", &["g00gle", "googel", "googl", "googgle", "google-login", "google-verify"]),
        ("microsoft", &["micr0soft", "micrsoft", "microsft", "mircosoft", "microsoft-login"]),
        ("amazon", &["amaz0n", "amazn", "arnazon", "amazon-verify", "amazon-login"]),
        ("facebook", &["faceb00k", "facebok", "faceb0ok", "facebook-verify", "facebook-login"]),
        ("whatsapp", &["whatsap", "whatspp", "whatsapp-verify", "whatsapp-update"]),
        ("instagram", &["instagrarn", "instagran", "insta-gram", "instagram-verify"]),
        ("paypal", &["paypa1", "paypai", "paypaI", "paypal-verify", "paypal-secure"]),
        ("netflix", &["netfl1x", "netflx", "netfiix", "netflix-verify"]),
        ("apple", &["appl3", "appie", "apple-login", "apple-verify"]),
        ("flipkart", &["flipkarl", "flipkart-verify", "flipkart-win"]),
    ];

    for &(brand, variants) in brands {
        // Check exact match (good)
        if domain == *brand || domain.contains(&format!("{}.com", brand)) || domain.contains(&format!("{}.in", brand)) {
            continue;
        }

        // Check for typosquatting variants
        for variant in variants {
            if domain.contains(variant) {
                score += 40;
                lookalike_detected = true;
                explanations.push(format!("Domain resembles '{}' but uses variant '{}' (+40)", brand, variant));
            }
        }

        // Check for brand name embedded in domain
        if domain.contains(brand) && !domain.starts_with(brand) {
            let after_brand = domain.split(brand).nth(1).unwrap_or("");
            if after_brand.starts_with("-") || after_brand.starts_with(".") {
                let is_official = domain.ends_with(".com") || domain.ends_with(".in") || domain.ends_with(".org");
                if !is_official || after_brand.starts_with(".") && !domain.starts_with(&format!("{}.", brand)) {
                    score += 30;
                    lookalike_detected = true;
                    explanations.push(format!("Domain embeds '{}' in suspicious context (+30)", brand));
                }
            }
        }
    }

    // Homoglyph detection
    let suspicious_chars = ['о', 'а', 'е', 'р', 'с', 'х', 'і'];
    if domain.chars().any(|c| suspicious_chars.contains(&c)) {
        score += 40;
        lookalike_detected = true;
        explanations.push("Domain contains Cyrillic/special characters that look like Latin (+40)".into());
    }

    Ok(ok(json!({
        "domain": req.domain,
        "lookalike_detected": lookalike_detected,
        "risk_score": score.min(100),
        "risk_level": get_risk_level(score),
        "explanation": explanations,
        "advice": if lookalike_detected {
            "🚫 This domain appears to imitate a legitimate brand. Do NOT enter credentials or payment info."
        } else {
            "✅ No lookalike patterns detected."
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
        r#"SELECT id, url, risk_score, is_malicious, scanned_at
           FROM url_scans WHERE user_id = $1 ORDER BY scanned_at DESC LIMIT 50"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?;

    Ok(ok(json!({ "history": crate::utils::response::rows_to_json(&history) })))
}
