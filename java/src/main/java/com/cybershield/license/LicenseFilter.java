package com.cybershield.license;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Refuses every backend request while the installed licence key is missing, invalid,
 * expired or bound to another machine. Only the health probe (needed by Docker) and the
 * read-only licence status endpoint stay reachable so the UI can explain why it is blocked.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class LicenseFilter extends OncePerRequestFilter {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final LicenseService license;

    public LicenseFilter(LicenseService license) { this.license = license; }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        String p = req.getRequestURI();
        return "OPTIONS".equalsIgnoreCase(req.getMethod())
                || "/health".equals(p)
                || "/api/license".equals(p);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (license.isValid()) {
            chain.doFilter(req, res);
            return;
        }
        res.setStatus(HttpServletResponse.SC_FORBIDDEN);
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        res.setCharacterEncoding("UTF-8");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", true);
        body.put("code", "UNLICENSED_COPY");
        body.put("message", "Unlicensed copy of CyberShield AI — " + license.status().reason());
        JSON.writeValue(res.getWriter(), body);
    }
}
