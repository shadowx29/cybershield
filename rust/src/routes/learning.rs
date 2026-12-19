use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use crate::AppState;
use crate::utils::response::{ok, err};
use axum::http::StatusCode;

#[derive(Deserialize)]
pub struct EnrollRequest {
    pub course_id: String,
}

#[derive(Deserialize)]
pub struct SubmitQuizRequest {
    pub answers: Vec<QuizAnswer>,
}

#[derive(Deserialize)]
pub struct QuizAnswer {
    pub question_index: usize,
    pub answer: String,
}

#[derive(Deserialize)]
pub struct SolveCtfRequest {
    pub flag: String,
}

// ============ SEED DATA ============

fn get_default_courses() -> Vec<Value> {
    vec![
        json!({
            "id": "course-1",
            "title": "Introduction to Cybersecurity",
            "category": "fundamentals",
            "difficulty": "beginner",
            "description": "Learn the basics of cybersecurity, common threats, and how to protect yourself online.",
            "points": 100,
            "modules": [
                "What is cybersecurity?",
                "Common types of threats",
                "Password security basics",
                "Safe browsing habits",
                "Two-factor authentication"
            ],
            "quiz": [
                {"question": "What does 2FA stand for?", "options": ["Two-Factor Authentication", "Two-Financial Access", "Total Firewall Alert", "Token File Authorization"], "correct": 0},
                {"question": "Which is the strongest password?", "options": ["password123", "P@ssw0rd!", "MyDogName2020", "Tr0ub4dor&3xample!"], "correct": 3},
                {"question": "What should you do with suspicious emails?", "options": ["Click the link to check", "Forward to friends", "Delete and report as phishing", "Reply asking who they are"], "correct": 2}
            ]
        }),
        json!({
            "id": "course-2",
            "title": "Phishing Awareness",
            "category": "threats",
            "difficulty": "beginner",
            "description": "Learn to identify and avoid phishing attacks across email, SMS, and social media.",
            "points": 150,
            "modules": [
                "What is phishing?",
                "Email phishing indicators",
                "SMS phishing (smishing)",
                "Voice phishing (vishing)",
                "How to report phishing"
            ],
            "quiz": [
                {"question": "What is the main goal of phishing?", "options": ["Steal personal information", "Spread viruses", "Overload websites", "All of the above"], "correct": 3},
                {"question": "Which is a sign of a phishing email?", "options": ["Personal greeting by name", "Generic greeting like 'Dear Customer'", "Email from your boss", "Email with your order details"], "correct": 1},
                {"question": "You receive a call claiming to be your bank asking for OTP. What do you do?", "options": ["Share the OTP", "Hang up and call bank's official number", "Give partial OTP", "Ask them to email instead"], "correct": 1}
            ]
        }),
        json!({
            "id": "course-3",
            "title": "Social Engineering Defense",
            "category": "threats",
            "difficulty": "intermediate",
            "description": "Understand social engineering tactics and how to defend against manipulation.",
            "points": 200,
            "modules": [
                "Psychology of social engineering",
                "Pretexting and baiting",
                "Authority impersonation",
                "Urgency and fear tactics",
                "Building resistance"
            ],
            "quiz": [
                {"question": "A caller says they're from CBI and threatens arrest. What's the likely scenario?", "options": ["Legitimate government call", "Digital arrest scam", "Telemarketing", "Survey call"], "correct": 1},
                {"question": "What is 'pretexting'?", "options": ["Creating fake identity to extract info", "Sending bulk emails", "Hacking passwords", "DDoS attack"], "correct": 0},
                {"question": "Which is a common social engineering tactic?", "options": ["Creating urgency", "Being transparent", "Sharing credentials", "Using encryption"], "correct": 0}
            ]
        }),
        json!({
            "id": "course-4",
            "title": "Password Security Masterclass",
            "category": "fundamentals",
            "difficulty": "beginner",
            "description": "Master the art of creating and managing secure passwords.",
            "points": 100,
            "modules": [
                "Why passwords matter",
                "Creating strong passwords",
                "Password managers",
                "Passphrases vs passwords",
                "Multi-factor authentication"
            ],
            "quiz": [
                {"question": "How often should you change passwords?", "options": ["Every day", "Every month", "Only when compromised or every 3-6 months", "Never"], "correct": 2},
                {"question": "What makes a password strong?", "options": ["Length, complexity, uniqueness", "Just length", "Just complexity", "Using your name"], "correct": 0},
                {"question": "Are password managers safe?", "options": ["No, they're dangerous", "Yes, they're safer than reusing passwords", "Only if free", "Only on desktop"], "correct": 1}
            ]
        }),
        json!({
            "id": "course-5",
            "title": "Mobile Security Essentials",
            "category": "fundamentals",
            "difficulty": "intermediate",
            "description": "Protect your smartphone from malware, scams, and unauthorized access.",
            "points": 150,
            "modules": [
                "Mobile malware types",
                "App permissions explained",
                "Safe app installation",
                "Mobile payment security",
                "Lost/stolen device protection"
            ],
            "quiz": [
                {"question": "Should you install apps from unknown sources?", "options": ["Yes, always", "Only if free", "No, only from official stores", "Only if recommended"], "correct": 2},
                {"question": "What does app permission 'access contacts' mean?", "options": ["App can read your contact list", "App can call your contacts", "App can delete contacts", "App can share contacts"], "correct": 0},
                {"question": "How to protect against fake UPI payment screenshots?", "options": ["Trust screenshots", "Verify in bank app directly", "Share screenshot with others", "Save the screenshot"], "correct": 1}
            ]
        }),
    ]
}

fn get_default_ctf() -> Vec<Value> {
    vec![
        json!({
            "id": "ctf-1",
            "title": "Find the Phishing URL",
            "category": "phishing",
            "difficulty": "easy",
            "points": 200,
            "description": "Which of these URLs is a phishing attempt? Look carefully at the domain names.",
            "challenge": "Which domain is most likely a phishing site pretending to be Google?\n\nA) google.com\nB) accounts.google.com\nC) g00gle-security-verify.com\nD) mail.google.com",
            "flag": "ctf{g00gle_security_verify}",
            "hints": ["Look for typosquatting", "Check for unusual TLDs", "Which domain isn't owned by Google?"]
        }),
        json!({
            "id": "ctf-2",
            "title": "Decode the Scam",
            "category": "fraud",
            "difficulty": "medium",
            "points": 300,
            "description": "Analyze this message and find the hidden flag.",
            "challenge": "A message says: 'Congratulations! You've won ₹10,00,000 in the KBC lottery! To claim your prize, share your bank details and pay a processing fee of ₹5000 via UPI to claim-prize@kbc-winner.'\n\nWhat type of scam is this? Enter the flag format: ctf{scam_type}",
            "flag": "ctf{lottery_scam}",
            "hints": ["Never pay to claim a prize", "KBC doesn't run WhatsApp lotteries", "Look for urgency and payment requests"]
        }),
        json!({
            "id": "ctf-3",
            "title": "Digital Arrest Detection",
            "category": "social_engineering",
            "difficulty": "hard",
            "points": 400,
            "description": "Identify the red flags in a digital arrest scam transcript.",
            "challenge": "A caller says: 'I am Inspector Sharma from CBI. Your face was found in a money laundering case. You are under digital arrest. Do not tell anyone. Transfer ₹50,000 to clear your name.'\n\nHow many major red flags can you identify? Enter as: ctf{number_of_flags}\n\n(Major flags: fake authority, digital arrest threat, secrecy demand, money transfer demand, video call claim)",
            "flag": "ctf{5}",
            "hints": ["CBI doesn't make arrests over phone", "Digital arrest doesn't exist in law", "Police never ask for money", "Secrecy is a huge red flag", "Count each distinct manipulation tactic"]
        }),
    ]
}

// ============ ENDPOINTS ============

pub async fn list_courses(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // Try to get user enrollments if authenticated
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret).ok();
    let uid = user_id.and_then(|id| uuid::Uuid::parse_str(&id).ok());

    let courses = get_default_courses();

    // Get user's enrollment status
    let enrollments = if let Some(uid) = uid {
        sqlx::query(
            r#"SELECT course_id, progress, completed, score FROM enrollments WHERE user_id = $1"#,
        )
        .bind(uid)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    } else {
        vec![]
    };

    let courses_with_status: Vec<Value> = courses.into_iter().map(|mut c| {
        let course_id = c["id"].as_str().unwrap_or("");
        let enrollment = enrollments.iter().find(|e| {
            e.try_get::<uuid::Uuid, _>("course_id")
                .map(|cid| cid.to_string() == course_id)
                .unwrap_or(false)
        });
        if let Some(enrollment) = enrollment {
            c["enrolled"] = json!(true);
            c["progress"] = json!(enrollment.try_get::<i32, _>("progress").ok());
            c["completed"] = json!(enrollment.try_get::<bool, _>("completed").ok());
            c["score"] = json!(enrollment.try_get::<i32, _>("score").ok());
        } else {
            c["enrolled"] = json!(false);
        }
        c
    }).collect();

    Ok(ok(json!({
        "courses": courses_with_status,
        "total_courses": courses_with_status.len()
    })))
}

pub async fn get_course(
    State(_state): State<Arc<AppState>>,
    Path(course_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let courses = get_default_courses();
    let course = courses.iter().find(|c| c["id"] == course_id)
        .cloned()
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Course not found"))?;

    Ok(ok(json!({ "course": course })))
}

pub async fn enroll(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    // Check if course exists
    let courses = get_default_courses();
    let course_exists = courses.iter().any(|c| c["id"] == req.course_id);
    if !course_exists {
        return Err(err(StatusCode::NOT_FOUND, "Course not found"));
    }

    // Find actual course UUID (or use a generated one)
    let course_uuid = sqlx::query!(
        r#"INSERT INTO courses (title, description, category, difficulty, points)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT DO NOTHING
           RETURNING id"#,
        courses.iter().find(|c| c["id"] == req.course_id).map(|c| c["title"].as_str().unwrap_or("")).unwrap_or(""),
        courses.iter().find(|c| c["id"] == req.course_id).map(|c| c["description"].as_str().unwrap_or("")).unwrap_or(""),
        courses.iter().find(|c| c["id"] == req.course_id).map(|c| c["category"].as_str().unwrap_or("")).unwrap_or(""),
        courses.iter().find(|c| c["id"] == req.course_id).map(|c| c["difficulty"].as_str().unwrap_or("")).unwrap_or("beginner"),
        courses.iter().find(|c| c["id"] == req.course_id).map(|c| c["points"].as_i64().unwrap_or(100) as i32).unwrap_or(100)
    )
    .fetch_one(&state.db)
    .await
    .map(|row| row.id)
    .unwrap_or_default();

    // Enroll
    let _ = sqlx::query(
        r#"INSERT INTO enrollments (user_id, course_id) VALUES ($1, $2)
           ON CONFLICT (user_id, course_id) DO NOTHING"#
    )
    .bind(uid)
    .bind(course_uuid)
    .execute(&state.db)
    .await;

    // Audit log
    let _ = sqlx::query(
        r#"INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'enroll_course', 'course', $2, $3)"#
    )
    .bind(uid)
    .bind(&req.course_id)
    .bind(json!({ "course_title": req.course_id }))
    .execute(&state.db)
    .await.ok();

    Ok(ok(json!({
        "message": "Enrolled successfully",
        "course_id": req.course_id
    })))
}

pub async fn get_progress(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let enrollments = sqlx::query(
        r#"SELECT e.course_id, c.title, e.progress, e.completed, e.score, e.certificate_issued, e.enrolled_at
           FROM enrollments e LEFT JOIN courses c ON e.course_id = c.id
           WHERE e.user_id = $1 ORDER BY e.enrolled_at DESC"#,
    )
    .bind(uid)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let enrollment_json = crate::utils::response::rows_to_json(&enrollments);

    let completed = enrollment_json
        .iter()
        .filter(|e| e["completed"].as_bool().unwrap_or(false))
        .count();
    let total_points: i64 = enrollment_json
        .iter()
        .filter(|e| e["completed"].as_bool().unwrap_or(false))
        .filter_map(|e| e["score"].as_i64())
        .sum();

    let total_courses = enrollment_json.len();
    let completion_rate = if total_courses > 0 {
        (completed as f64 / total_courses as f64 * 100.0) as i32
    } else {
        0
    };

    Ok(ok(json!({
        "enrollments": enrollment_json,
        "stats": {
            "total_enrolled": total_courses,
            "completed": completed,
            "completion_rate": completion_rate,
            "total_points": total_points
        }
    })))
}

pub async fn get_quiz(
    State(_state): State<Arc<AppState>>,
    Path(course_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let courses = get_default_courses();
    let course = courses.iter().find(|c| c["id"] == course_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Course not found"))?;

    Ok(ok(json!({
        "course_id": course_id,
        "course_title": course["title"],
        "quiz": course["quiz"],
        "total_questions": course["quiz"].as_array().map(|a| a.len()).unwrap_or(0)
    })))
}

pub async fn submit_quiz(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(course_id): Path<String>,
    Json(req): Json<SubmitQuizRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let courses = get_default_courses();
    let course = courses.iter().find(|c| c["id"] == course_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Course not found"))?;

    let quiz = course["quiz"].as_array()
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "Quiz not found"))?;

    let mut correct = 0;
    let mut results: Vec<Value> = Vec::new();

    for answer in &req.answers {
        if let Some(question) = quiz.get(answer.question_index) {
            let correct_answer = question["correct"].as_i64().unwrap_or(0);
            let is_correct = answer.answer.parse::<i64>().ok() == Some(correct_answer);

            if is_correct {
                correct += 1;
            }

            results.push(json!({
                "question_index": answer.question_index,
                "correct": is_correct,
                "your_answer": answer.answer,
                "correct_answer": correct_answer,
                "explanation": question["explanation"]
            }));
        }
    }

    let total = quiz.len();
    let score_percentage = if total > 0 { (correct as f64 / total as f64 * 100.0) as i32 } else { 0 };
    let passed = score_percentage >= 70;
    let points = course["points"].as_i64().unwrap_or(100);

    // Update enrollment if exists
    if passed {
        let course_uuid = sqlx::query!(
            r#"SELECT id FROM courses WHERE title = $1 LIMIT 1"#,
            course["title"].as_str().unwrap_or("")
        ).fetch_optional(&state.db).await.ok().flatten().map(|r| r.id);

        if let Some(cid) = course_uuid {
            let _ = sqlx::query(
                r#"UPDATE enrollments SET completed = TRUE, score = $1, progress = 100,
                   certificate_issued = TRUE, completed_at = NOW()
                   WHERE user_id = $2 AND course_id = $3"#
            )
            .bind(score_percentage as i32)
            .bind(uid)
            .bind(cid)
            .execute(&state.db)
            .await;
        }
    } else {
        let course_uuid = sqlx::query!(
            r#"SELECT id FROM courses WHERE title = $1 LIMIT 1"#,
            course["title"].as_str().unwrap_or("")
        ).fetch_optional(&state.db).await.ok().flatten().map(|r| r.id);

        if let Some(cid) = course_uuid {
            let _ = sqlx::query(
                r#"UPDATE enrollments SET score = $1, progress = $2
                   WHERE user_id = $3 AND course_id = $4"#
            )
            .bind(score_percentage as i32)
            .bind((score_percentage / 10).min(99))
            .bind(uid)
            .bind(cid)
            .execute(&state.db)
            .await;
        }
    }

    Ok(ok(json!({
        "score": score_percentage,
        "correct": correct,
        "total": total,
        "passed": passed,
        "points_earned": if passed { points } else { 0 },
        "certificate_issued": passed,
        "results": results
    })))
}

pub async fn list_ctf(
    State(_state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let challenges = get_default_ctf();
    Ok(ok(json!({
        "challenges": challenges,
        "total": challenges.len()
    })))
}

pub async fn solve_ctf(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(challenge_id): Path<String>,
    Json(req): Json<SolveCtfRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let challenges = get_default_ctf();
    let challenge = challenges.iter().find(|c| c["id"] == challenge_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Challenge not found"))?;

    let correct_flag = challenge["flag"].as_str().unwrap_or("");
    let is_correct = req.flag.trim() == correct_flag;

    let points = if is_correct { challenge["points"].as_i64().unwrap_or(0) } else { 0 };

    if is_correct {
        // Record solve
        let _ = sqlx::query(
            r#"INSERT INTO ctf_solves (user_id, challenge_id) VALUES ($1, $2)
               ON CONFLICT (user_id, challenge_id) DO NOTHING"#
        )
        .bind(uid)
        .bind(&challenge_id)
        .execute(&state.db)
        .await;

        // Audit
        let _ = sqlx::query(
            r#"INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
               VALUES ($1, 'ctf_solved', 'ctf', $2, $3)"#
        )
        .bind(uid)
        .bind(&challenge_id)
        .bind(json!({ "points": points }))
        .execute(&state.db)
        .await.ok();
    }

    Ok(ok(json!({
        "correct": is_correct,
        "points_earned": points,
        "message": if is_correct {
            format!("🎉 Correct! You earned {} points!", points)
        } else {
            "❌ Wrong flag. Try again!".to_string()
        },
        "hint": if !is_correct {
            challenge["hints"].as_array().and_then(|h| h.first()).cloned()
        } else {
            None
        }
    })))
}

pub async fn get_certificate(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(course_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let user_id = crate::middleware::jwt::extract_user_id(&headers, &state.jwt_secret)?;
    let uid = uuid::Uuid::parse_str(&user_id).unwrap_or_default();

    let enrollment = sqlx::query!(
        r#"SELECT e.completed, e.score, e.completed_at, c.title, u.username
           FROM enrollments e
           JOIN courses c ON e.course_id = c.id
           JOIN users u ON e.user_id = u.id
           WHERE u.id = $1 AND c.id::text = $2 AND e.completed = TRUE"#,
        uid, course_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("DB error: {}", e)))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Course not completed yet"))?;

    Ok(ok(json!({
        "certificate": {
            "issuer": "CyberShield AI Academy",
            "recipient": enrollment.username,
            "course": enrollment.title,
            "score": enrollment.score,
            "completed_at": enrollment.completed_at,
            "certificate_id": uuid::Uuid::new_v4().to_string(),
            "verification_url": format!("/api/v1/learning/verify/{}", uuid::Uuid::new_v4())
        }
    })))
}
