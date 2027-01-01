package com.cybershield.common;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import java.util.LinkedHashMap;
import java.util.Map;

public final class Api {
    private Api() {}
    public static Map<String, Object> map(Object... kv) {
        LinkedHashMap<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put(String.valueOf(kv[i]), kv[i + 1]);
        return m;
    }
    public static Map<String, Object> ok(Object... kv) {
        LinkedHashMap<String, Object> m = new LinkedHashMap<>();
        m.put("error", false);
        for (int i = 0; i + 1 < kv.length; i += 2) m.put(String.valueOf(kv[i]), kv[i + 1]);
        return m;
    }
    public static ResponseEntity<Map<String, Object>> created(Object... kv) {
        return ResponseEntity.status(HttpStatus.CREATED).body(ok(kv));
    }
    public static String uid(HttpServletRequest req) { return (String) req.getAttribute("uid"); }
    public static String role(HttpServletRequest req) {
        String r = (String) req.getAttribute("role");
        return r == null ? "user" : r;
    }
    public static String requireUid(HttpServletRequest req) {
        String u = uid(req);
        if (u == null) throw new ApiException(401, "Authentication required");
        return u;
    }
    public static void requireAdmin(HttpServletRequest req) {
        if (!"admin".equals(role(req))) throw new ApiException(403, "Admin access required");
    }
    public static int clamp(int v) { return Math.max(0, Math.min(100, v)); }
    public static String level(int s) { return s >= 70 ? "High risk" : s >= 40 ? "Medium risk" : "Low risk"; }
    public static String badge(int s) { return s >= 70 ? "high" : s >= 40 ? "medium" : "low"; }
}

@ControllerAdvice
class ApiExceptionHandler {
    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String, Object>> handle(ApiException e) {
        return ResponseEntity.status(e.status).body(Api.map("error", true, "message", e.getMessage()));
    }
    @ExceptionHandler(org.springframework.web.servlet.resource.NoResourceFoundException.class)
    ResponseEntity<Map<String, Object>> notFound() {
        return ResponseEntity.status(404).body(Api.map("error", true, "message", "Not found"));
    }
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> handle(Exception e) {
        return ResponseEntity.status(500).body(Api.map("error", true, "message", "Internal error: " + e.getMessage()));
    }
}
