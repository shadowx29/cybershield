package com.cybershield;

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
    public static void main(String[] args) { SpringApplication.run(Application.class, args); }

    /** Seed the default admin account once on a fresh database. */
    @Bean CommandLineRunner seedAdmin(JdbcTemplate db) {
        return args -> {
            Integer n = db.queryForObject("SELECT count(*) FROM java_users WHERE username='admin'", Integer.class);
            if (n != null && n == 0) {
                db.update("INSERT INTO java_users(id,username,email,password_hash,role) VALUES(?,?,?,?,'admin')",
                        UUID.randomUUID().toString(), "admin", "admin@cybershield.local",
                        new BCryptPasswordEncoder().encode("admin123"));
            }
        };
    }
}

@RestController
class HealthController {
    @GetMapping("/health")
    Map<String, Object> health() {
        return Map.of("service", "CyberShield AI (Java)", "status", "healthy", "version", "0.1.0");
    }
    @GetMapping("/")
    Map<String, Object> index() {
        return Map.of("service", "CyberShield AI", "docs", "/health", "note", "Java port running alongside the Rust backend");
    }
}
