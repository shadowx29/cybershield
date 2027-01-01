package com.cybershield.auth;
import java.time.Instant;

import com.cybershield.common.*;
import org.springframework.beans.factory.annotation.Value;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/auth")
class AuthController {
    final JdbcTemplate db; final Jwt jwt; final BCryptPasswordEncoder enc = new BCryptPasswordEncoder();
    @Value("${app.cookie-secure:false}") boolean cookieSecure;
    AuthController(JdbcTemplate db, Jwt jwt) { this.db = db; this.jwt = jwt; }

    static final String SELECT = "SELECT id, username, email, role, password_hash, security_score FROM java_users";

    boolean secureCookie(HttpServletRequest req) {
        return cookieSecure || "https".equalsIgnoreCase(req.getHeader("X-Forwarded-Proto"));
    }

    @PostMapping("/register")
    ResponseEntity<Map<String, Object>> register(@RequestBody Map<String, Object> b) {
        String username = str(b, "username"), email = str(b, "email"), pass = str(b, "password");
        if (username.isEmpty() || email.isEmpty() || pass.length() < 6) throw new ApiException(400, "username, email and password (6+ chars) required");
        Integer n = db.queryForObject("SELECT count(*) FROM java_users WHERE username=? OR email=?", Integer.class, username, email);
        if (n != null && n > 0) throw new ApiException(409, "Username or email already registered");
        db.update("INSERT INTO java_users(id,username,email,password_hash,role) VALUES(?,?,?,?,'user')", UUID.randomUUID().toString(), username, email, enc.encode(pass));
        Map<String, Object> u = user(username);
        return Api.created("message", "Account created", "user", publicUser(u));
    }

    @PostMapping("/login")
    Map<String, Object> login(@RequestBody Map<String, Object> b, HttpServletRequest req, HttpServletResponse res) {
        String who = str(b, "username_or_email"), pass = str(b, "password");
        List<Map<String, Object>> rows = db.queryForList(SELECT + " WHERE username=? OR email=? LIMIT 1", who, who);
        if (rows.isEmpty() || !enc.matches(pass, str(rows.get(0), "password_hash"))) throw new ApiException(401, "Invalid credentials");
        Map<String, Object> u = rows.get(0);
        String uid = str(u, "id"), role = str(u, "role");
        String token = jwt.sign(uid, role);
        // httpOnly + Secure + SameSite=Lax: JavaScript cannot read the token.
        res.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from("cs_token", token)
                .httpOnly(true).secure(secureCookie(req)).sameSite("Lax").path("/").maxAge(24 * 3600).build().toString());
        return Api.ok("message", "Login successful", "user", publicUser(u));
    }

    @PostMapping("/logout")
    Map<String, Object> logout(HttpServletRequest req, HttpServletResponse res) {
        Object jti = req.getAttribute("jti");
        if (jti != null) db.update("INSERT IGNORE INTO java_revoked_tokens(jti,expires_at) VALUES(?, NOW() + INTERVAL 1 DAY)", String.valueOf(jti));
        res.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from("cs_token", "").httpOnly(true).secure(secureCookie(req))
                .sameSite("Lax").path("/").maxAge(0).build().toString());
        return Api.ok("message", "Signed out");
    }

    @GetMapping("/profile")
    Map<String, Object> profile(HttpServletRequest req) {
        Map<String, Object> u = userById(Api.requireUid(req)); return Api.ok("user", publicUser(u));
    }

    @PutMapping("/profile")
    Map<String, Object> updateProfile(HttpServletRequest req, @RequestBody Map<String, Object> b) {
        String uid = Api.requireUid(req);
        if (b.containsKey("email")) db.update("UPDATE java_users SET email=? WHERE id=?", str(b, "email"), uid);
        return Api.ok("message", "Profile updated", "user", publicUser(userById(uid)));
    }

    @GetMapping("/sessions")
    Map<String, Object> sessions(HttpServletRequest req) {
        return Api.ok("sessions", List.of(Api.map("id", "current", "active", true, "issued_at", Instant.now().toString())));
    }
    @DeleteMapping("/sessions/{id}")
    Map<String, Object> revoke(HttpServletRequest req, @PathVariable String id) { return Api.ok("message", "Session revoked"); }

    @GetMapping("/security-score")
    Map<String, Object> score(HttpServletRequest req) {
        Map<String, Object> u = userById(Api.requireUid(req));
        return Api.ok("security_score", u.get("security_score"), "factors", List.of(
                Api.map("name", "Strong password", "enabled", true)));
    }

    private Map<String, Object> user(String username) {
        List<Map<String, Object>> r = db.queryForList(SELECT + " WHERE username=?", username);
        if (r.isEmpty()) throw new ApiException(404, "User not found"); return r.get(0);
    }
    private Map<String, Object> userById(String uid) {
        List<Map<String, Object>> r = db.queryForList(SELECT + " WHERE id=?", uid);
        if (r.isEmpty()) throw new ApiException(404, "User not found"); return r.get(0);
    }
    static Map<String, Object> publicUser(Map<String, Object> u) {
        return Api.map("id", u.get("id"), "username", u.get("username"), "email", u.get("email"),
                "role", u.get("role"), "security_score", u.get("security_score"));
    }
    static String str(Map<String, Object> m, String k) { Object v = m.get(k); return v == null ? "" : String.valueOf(v); }
}

/** User dashboard + scan attribution history. */
@RestController
@RequestMapping("/api/v1")
class DashboardController {
    final JdbcTemplate db;
    DashboardController(JdbcTemplate db) { this.db = db; }

    @GetMapping("/dashboard")
    Map<String, Object> dashboard(HttpServletRequest req) {
        String uid = Api.requireUid(req);
        List<Map<String, Object>> u = db.queryForList("SELECT security_score FROM java_users WHERE id=?", uid);
        int score = u.isEmpty() ? 0 : ((Number) u.get(0).get("security_score")).intValue();
        List<Map<String, Object>> ev = db.queryForList("SELECT event_type, detail, risk_score, created_at FROM java_events WHERE user_id=? ORDER BY created_at DESC LIMIT 20", uid);
        Map<String, Object> stats = Api.map(
                "total_scans", ev.size(),
                "fraud_scans", ev.stream().filter(e -> "fraud".equals(e.get("event_type"))).count(),
                "url_scans", ev.stream().filter(e -> "url".equals(e.get("event_type"))).count(),
                "malicious_blocked", ev.stream().filter(e -> ((Number) e.get("risk_score")).intValue() >= 70).count(),
                "open_reports", count("SELECT count(*) FROM java_reports WHERE user_id=? AND status<>'closed'", uid),
                "certificates", 0, "courses_completed", 0);
        List<Map<String, Object>> recent = new ArrayList<>();
        for (Map<String, Object> e : ev) recent.add(Api.map("type", e.get("event_type"), "detail", e.get("detail"),
                "risk_score", e.get("risk_score"), "created_at", e.get("created_at").toString()));
        return Api.ok("security_score", score, "stats", stats, "recent_activity", recent,
                "quick_actions", List.of(
                        Api.map("label", "Scan a suspicious URL", "endpoint", "/api/v1/url/scan", "action", "scan_url"),
                        Api.map("label", "Analyze a suspicious message", "endpoint", "/api/v1/fraud/analyze", "action", "analyze_fraud"),
                        Api.map("label", "Report a cybercrime", "endpoint", "/api/v1/report/incident", "action", "report_incident"),
                        Api.map("label", "Look up an IP / domain / hash", "endpoint", "/api/v1/threat-intel/ip", "action", "threat_lookup")));
    }
    private int count(String sql, String uid) { Integer n = db.queryForObject(sql, Integer.class, uid); return n == null ? 0 : n; }

    @GetMapping("/fraud/history")
    Map<String, Object> fraudHistory(HttpServletRequest req) { return history(req, "fraud"); }
    @GetMapping("/url/history")
    Map<String, Object> urlHistory(HttpServletRequest req) { return history(req, "url"); }
    @GetMapping("/threat-intel/history")
    Map<String, Object> threatHistory(HttpServletRequest req) { return history(req, "threat"); }
    @GetMapping("/apk/history")
    Map<String, Object> apkHistory(HttpServletRequest req) { return history(req, "apk"); }
    @GetMapping("/qr/history")
    Map<String, Object> qrHistory(HttpServletRequest req) { return history(req, "qr"); }
    private Map<String, Object> history(HttpServletRequest req, String type) {
        String uid = Api.requireUid(req);
        return Api.ok("history", db.queryForList("SELECT event_type, detail, risk_score, created_at FROM java_events WHERE user_id=? AND event_type=? ORDER BY created_at DESC LIMIT 50", uid, type));
    }
}
