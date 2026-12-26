package com.cybershield.license;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Public, read-only licence status (allowed even when the licence check fails). */
@RestController
public class LicenseController {
    private final LicenseService license;

    public LicenseController(LicenseService license) { this.license = license; }

    @GetMapping("/api/license")
    Map<String, Object> status() {
        LicenseService.Status s = license.status();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", s.valid());
        out.put("product", LicenseService.PRODUCT);
        out.put("licensee", s.licensee());
        out.put("expires_at", s.expiresAt());
        out.put("machine_bound", s.machineBound());
        out.put("reason", s.reason());
        return out;
    }
}
