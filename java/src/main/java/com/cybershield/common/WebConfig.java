package com.cybershield.common;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override public void addCorsMappings(CorsRegistry r) {
        r.addMapping("/**").allowedOriginPatterns("*").allowedMethods("*").allowedHeaders("*");
    }
    @Bean RestTemplate restTemplate() { return new RestTemplate(); }
    @Bean AuthFilter authFilter(Jwt jwt) { return new AuthFilter(jwt); }
    @Bean RateLimitFilter rateLimitFilter() { return new RateLimitFilter(); }
}

/** Optional JWT: attaches uid/role when a valid Bearer token is present. */
class AuthFilter extends OncePerRequestFilter {
    private final Jwt jwt;
    AuthFilter(Jwt jwt) { this.jwt = jwt; }
    @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String h = req.getHeader("Authorization");
        if (h != null && h.startsWith("Bearer ")) {
            String t = h.substring(7);
            String u = jwt.uid(t);
            if (u != null) { req.setAttribute("uid", u); req.setAttribute("role", jwt.role(t)); }
        }
        chain.doFilter(req, res);
    }
}

/** Per-IP rate limiting: 10/min auth, 100/min rest. */
class RateLimitFilter extends OncePerRequestFilter {
    private final Map<String, ArrayDeque<Long>> hits = new ConcurrentHashMap<>();
    private static final ObjectMapper JSON = new ObjectMapper();
    @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String ip = Optional.ofNullable(req.getHeader("X-Forwarded-For")).orElse(req.getRemoteAddr()).split(",")[0].trim();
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
