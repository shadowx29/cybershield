package com.cybershield.common;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Value("${app.cors-origins:http://localhost:3000,http://localhost:5173,https://localhost}")
    String corsOrigins;

    String[] origins() { return Arrays.stream(corsOrigins.split(",")).map(String::trim).toArray(String[]::new); }

    @Override public void addCorsMappings(CorsRegistry r) {
        r.addMapping("/**")
                .allowedOriginPatterns(origins())
                .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                .allowedHeaders("Content-Type", "Authorization", "X-Requested-With")
                .allowCredentials(true)
                .maxAge(3600);
    }
    @Bean RestTemplate restTemplate() { return new RestTemplate(); }
    @Bean AuthFilter authFilter(Jwt jwt, JdbcTemplate db) { return new AuthFilter(jwt, db); }
    @Bean RateLimitFilter rateLimitFilter() { return new RateLimitFilter(); }
}

/** Optional JWT: Bearer header (API clients) or httpOnly cookie (browser). */
class AuthFilter extends OncePerRequestFilter {
    private final Jwt jwt; private final JdbcTemplate db;
    AuthFilter(Jwt jwt, JdbcTemplate db) { this.jwt = jwt; this.db = db; }
    @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String t = null;
        String h = req.getHeader("Authorization");
        if (h != null && h.startsWith("Bearer ")) t = h.substring(7);
        if (t == null && req.getCookies() != null)
            for (Cookie c : req.getCookies()) if ("cs_token".equals(c.getName())) { t = c.getValue(); break; }
        if (t != null) {
            String jti = jwt.jti(t);
            boolean revoked = jti != null && db.queryForObject("SELECT count(*) FROM java_revoked_tokens WHERE jti=?", Integer.class, jti) > 0;
            String u = revoked ? null : jwt.uid(t);
            if (u != null) { req.setAttribute("uid", u); req.setAttribute("role", jwt.role(t)); req.setAttribute("jti", jti); }
        }
        chain.doFilter(req, res);
    }
}

/** Per-IP rate limiting. X-Forwarded-For is trusted ONLY from private/proxy peers. */
class RateLimitFilter extends OncePerRequestFilter {
    private final Map<String, ArrayDeque<Long>> hits = new ConcurrentHashMap<>();
    private static final ObjectMapper JSON = new ObjectMapper();
    @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String peer = req.getRemoteAddr();
        String ip = peer;
        boolean proxyPeer = peer.startsWith("172.") || peer.startsWith("10.") || peer.startsWith("192.168.")
                || peer.startsWith("0:0:0:0") || peer.startsWith("127.");
        if (proxyPeer) {
            String xff = req.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) ip = xff.split(",")[0].trim();
        }
        boolean auth = req.getRequestURI().startsWith("/api/auth");
        int max = auth ? 10 : 100;
        long now = System.currentTimeMillis();
        ArrayDeque<Long> q = hits.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && now - q.peekFirst() > 60_000) q.pollFirst();
            if (q.size() >= max) {
                res.setStatus(429); res.setContentType("application/json");
                JSON.writeValue(res.getWriter(), Api.map("error", true, "message", "Rate limit exceeded. Try again later.", "retry_after_secs", 60));
                return;
            }
            q.addLast(now);
        }
        chain.doFilter(req, res);
    }
}
