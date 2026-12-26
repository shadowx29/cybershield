package com.cybershield;

import com.cybershield.license.LicenseService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

@SpringBootApplication
public class Application {
    private static final Logger log = LoggerFactory.getLogger(Application.class);

    public static void main(String[] args) { SpringApplication.run(Application.class, args); }

    /**
     * Seed the first admin account on a fresh database. Skipped entirely on an unlicensed
     * copy, and requires ADMIN_PASSWORD from the environment — there is no built-in default.
     */
    @Bean CommandLineRunner seedAdmin(JdbcTemplate db, LicenseService license,
                                      @Value("${app.admin.password:}") String adminPassword) {
        return args -> {
            if (!license.isValid()) {
                log.warn("Skipping admin seed: this copy is not licensed.");
                return;
            }
            if (adminPassword == null || adminPassword.isBlank()) {
                log.warn("ADMIN_PASSWORD is not set; skipping admin seed. Set it in .env before starting on a fresh database.");
                return;
            }
            Integer n = db.queryForObject("SELECT count(*) FROM java_users WHERE username='admin'", Integer.class);
            if (n != null && n == 0) {
                db.update("INSERT INTO java_users(id,username,email,password_hash,role) VALUES(?,?,?,?,'admin')",
                        UUID.randomUUID().toString(), "admin", "admin@cybershield.local",
                        new BCryptPasswordEncoder().encode(adminPassword));
            }
        };
    }
}

@RestController
class HealthController {
    private final LicenseService license;
    HealthController(LicenseService license) { this.license = license; }

    @GetMapping("/health")
    Map<String, Object> health() {
        return Map.of("service", "CyberShield AI (Java)", "status", "healthy", "version", "0.1.0",
                "licensed", license.isValid());
    }
    @GetMapping("/")
    Map<String, Object> index() {
        return Map.of("service", "CyberShield AI", "docs", "/health", "licensed", license.isValid());
    }
}
