package com.cybershield;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class ThreatDetectionController {

    @Autowired
    private UserRepository userRepo;

    @PostMapping("/detect")
    public ResponseEntity<ThreatDetectResponse> detect(@RequestBody ThreatDetectRequest request) {
        // Simple mock detection logic: flag if ip starts with 10.x or contains suspicious patterns
        String threats = "";
        if (request.ip().startsWith("10.")) {
            threats = "Potential internal threat";
        } else if (request.url.contains("@")) {
            threats = "Suspicious domain detected";
        }
        return ResponseEntity.ok(new ThreatDetectResponse(Map.of(
                "status", "completed",
                "threats", threats,
                "timestamp", java.time.Instant.now()
        )));
    }
}