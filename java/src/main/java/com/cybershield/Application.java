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
     * Ensure the admin account exists and its password matches ADMIN_PASSWORD from the
     * environment. The account is created on a fresh database and, if ADMIN_PASSWORD is
     * changed later (for example after --force-env or editing .env), the stored hash is
     * updated on the next start so the value in .env always works. Skipped entirely on an
     * unlicensed copy, and there is no built-in default password.
     */
    @Bean CommandLineRunner seedAdmin(JdbcTemplate db, LicenseService license,
                                      @Value("${app.admin.password:}") String adminPassword) {
        return args -> {
            if (!license.isValid()) {
                log.warn("Skipping admin seed: this copy is not licensed.");
                return;
            }
            if (adminPassword == null || adminPassword.isBlank()) {
                log.warn("ADMIN_PASSWORD is not set; skipping admin seed. Set it in .env and restart.");
                return;
            }
            BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
            Integer n = db.queryForObject("SELECT count(*) FROM java_users WHERE username='admin'", Integer.class);
            if (n == null || n == 0) {
                db.update("INSERT INTO java_users(id,username,email,password_hash,role) VALUES(?,?,?,?,'admin')",
                        UUID.randomUUID().toString(), "admin", "admin@cybershield.local",
                        encoder.encode(adminPassword));
                log.info("Admin account seeded from ADMIN_PASSWORD.");
                return;
            }
            String currentHash = db.queryForObject(
                    "SELECT password_hash FROM java_users WHERE username='admin'", String.class);
            if (currentHash == null || !encoder.matches(adminPassword, currentHash)) {
                db.update("UPDATE java_users SET password_hash=?, role='admin' WHERE username='admin'",
                        encoder.encode(adminPassword));
                log.info("Admin password synchronised with ADMIN_PASSWORD from the environment.");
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
