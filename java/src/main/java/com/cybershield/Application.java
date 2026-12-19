package com.cybershield;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@SpringBootApplication
public class Application {
    public static void main(String[] args) { SpringApplication.run(Application.class, args); }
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
