package com.cybershield.license;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;

/**
 * Offline licence verification for CyberShield AI.
 *
 * <p>Key format: {@code CS1.<base64url(payload JSON)>.<base64url(Ed25519 signature)>}.
 * The signature covers the raw payload JSON bytes. Only the public key lives in this
 * repository; the private key is held by the copyright owner and never ships with the
 * project, so copies cannot mint their own licence keys.</p>
 *
 * <p>Payload fields: {@code product} (must be cybershield-ai), {@code licensee},
 * {@code exp} (epoch seconds, required), optional {@code machine} (first 32 hex chars of
 * SHA-256 of the host's machine-id) and optional {@code instance}.</p>
 */
@Service
public class LicenseService {
    private static final Logger log = LoggerFactory.getLogger(LicenseService.class);

    /** Ed25519 public key (X.509 SubjectPublicKeyInfo, base64). The private key is NOT in the repo. */
    static final String PUBLIC_KEY_B64 = "MCowBQYDK2VwAyEA5vxjezGPO2UdFsB7CZeEbH57bTztSIfMQSkEKIawr7Q=";

    static final String PRODUCT = "cybershield-ai";
    static final String PREFIX = "CS1";

    /**
     * SHA-256 (hex) of the base64url signature segment of licence keys that have been
     * withdrawn. Checked before the signature so a leaked portable key stops working as
     * soon as the owner updates. The current owner key and newly issued bound keys are
     * not listed here.
     */
    static final Set<String> REVOKED_SIGNATURE_SHA256 = Set.of(
            // Old portable "self-host" key (no machine or instance binding), revoked 2026-12-31.
            "35d373dfebc9ae0643745d108fedd4ea8e3194552915b5da05ded6b8fa8ad7d6",
            // Old unbound owner key (instance "primary"), superseded by the machine-bound key.
            "f8d4339e8802529fb6f8de07b824132975666ba5e0bd8ae194286bc677ae4e32");

    private final String keyProperty;
    private final String fileProperty;
    private final String instance;
    private final String machineIdFile;
    private final ObjectMapper json = new ObjectMapper();

    private volatile Status status = new Status(false, null, null, null, "Licence has not been checked yet.");

    public LicenseService(@Value("${app.license.key:}") String keyProperty,
                          @Value("${app.license.file:}") String fileProperty,
                          @Value("${app.license.instance:}") String instance,
                          @Value("${app.license.machine-id-file:/etc/machine-id}") String machineIdFile) {
        this.keyProperty = keyProperty;
        this.fileProperty = fileProperty;
        this.instance = instance == null ? "" : instance.trim();
        this.machineIdFile = machineIdFile;
    }

    /** Public licence state. Never includes the key itself or the machine fingerprint. */
    public record Status(boolean valid, String licensee, Long expiresAt, Boolean machineBound, String reason) {}

    public Status status() { return status; }
    public boolean isValid() { return status.valid(); }

    @PostConstruct
    void verifyOnStartup() {
        status = verify(readKey());
        if (status.valid()) {
            log.info("Licence valid for '{}' (machine-bound: {}, expires: {})",
                    status.licensee(), status.machineBound(),
                    status.expiresAt() == null ? "never" : Instant.ofEpochSecond(status.expiresAt()));
        } else {
            log.warn("LICENCE CHECK FAILED: {}. The API will refuse requests until a valid licence is installed.", status.reason());
        }
    }

    private String readKey() {
        String k = keyProperty;
        if ((k == null || k.isBlank()) && fileProperty != null && !fileProperty.isBlank()) {
            try {
                k = Files.readString(Path.of(fileProperty.trim()), StandardCharsets.UTF_8);
            } catch (Exception e) {
                log.warn("Could not read licence file '{}': {}", fileProperty, e.getMessage());
            }
        }
        return k == null ? "" : k.trim();
    }

    Status verify(String key) {
        if (key == null || key.isBlank())
            return invalid("No licence key found. Set LICENSE_KEY in .env.");
        String[] parts = key.split("\\.", -1);
        if (parts.length != 3 || !PREFIX.equals(parts[0]))
            return invalid("Licence key is malformed.");
        try {
            if (REVOKED_SIGNATURE_SHA256.contains(sha256Hex(parts[2]))) {
                return invalid("Licence has been revoked.");
            }
            byte[] payloadBytes = Base64.getUrlDecoder().decode(parts[1]);
            byte[] signature = Base64.getUrlDecoder().decode(parts[2]);

            PublicKey pub = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(PUBLIC_KEY_B64)));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(pub);
            verifier.update(payloadBytes);
            if (!verifier.verify(signature))
                return invalid("Licence signature is invalid.");

            JsonNode p = json.readTree(payloadBytes);
            if (!PRODUCT.equals(p.path("product").asText()))
                return invalid("Licence is for a different product.");

            long exp = p.path("exp").asLong(0);
            if (exp <= 0) return invalid("Licence has no expiry date.");
            if (Instant.now().getEpochSecond() > exp) return invalid("Licence has expired.");

            String claimInstance = p.path("instance").asText("");
            if (!claimInstance.isEmpty() && !instance.isEmpty() && !claimInstance.equals(instance))
                return invalid("Licence is for a different instance.");

            boolean machineBound = false;
            String claimMachine = p.path("machine").asText("");
            if (!claimMachine.isEmpty()) {
                machineBound = true;
                String local = machineFingerprint();
                if (local == null || local.isEmpty())
                    return invalid("Licence is bound to a machine, but this host's machine-id could not be read.");
                if (!local.equalsIgnoreCase(claimMachine))
                    return invalid("Licence is bound to a different machine.");
            }

            return new Status(true, p.path("licensee").asText(""), exp, machineBound, "Licence valid");
        } catch (Exception e) {
            return invalid("Licence key could not be verified.");
        }
    }

    /** First 32 hex chars of SHA-256 over /etc/machine-id with all whitespace removed. */
    String machineFingerprint() {
        try {
            String raw = Files.readString(Path.of(machineIdFile), StandardCharsets.UTF_8).replaceAll("\\s+", "");
            if (raw.isEmpty()) return null;
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 32);
        } catch (Exception e) {
            return null;
        }
    }

    static String sha256Hex(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 is required", e);
        }
    }

    private static Status invalid(String reason) { return new Status(false, null, null, null, reason); }
}
