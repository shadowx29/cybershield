package com.cybershield.common;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;

/** RFC 6238 TOTP (SHA-1, 6 digits, 30s, ±1 step) + base32 helpers. */
public final class Totp {
    private Totp() {}
    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static String generateSecret() {
        byte[] b = new byte[20]; new SecureRandom().nextBytes(b);
        return encode(b);
    }
    public static String encode(byte[] data) {
        StringBuilder sb = new StringBuilder(); int bits = 0, value = 0;
        for (byte x : data) {
            value = (value << 8) | (x & 0xff); bits += 8;
            while (bits >= 5) { sb.append(B32.charAt((value >>> (bits - 5)) & 31)); bits -= 5; }
        }
        if (bits > 0) sb.append(B32.charAt((value << (5 - bits)) & 31));
        return sb.toString();
    }
    public static byte[] decode(String s) {
        String v = s.toUpperCase().replace("=", "").replaceAll("\\s", "");
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int bits = 0, value = 0;
        for (char c : v.toCharArray()) {
            int i = B32.indexOf(c); if (i < 0) continue;
            value = (value << 5) | i; bits += 5;
            if (bits >= 8) { out.write((value >>> (bits - 8)) & 0xff); bits -= 8; }
        }
        return out.toByteArray();
    }
    public static String code(byte[] key, long counter) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] h = mac.doFinal(java.nio.ByteBuffer.allocate(8).putLong(counter).array());
            int o = h[h.length - 1] & 0x0f;
            int code = ((h[o] & 0x7f) << 24 | (h[o + 1] & 0xff) << 16 | (h[o + 2] & 0xff) << 8 | (h[o + 3] & 0xff)) % 1_000_000;
            return String.format("%06d", code);
        } catch (Exception e) { return ""; }
    }
    public static boolean verify(String secret, String code) {
        if (code == null || code.length() != 6) return false;
        byte[] key = decode(secret); long step = Instant.now().getEpochSecond() / 30;
        for (int d = -1; d <= 1; d++) if (code(key, step + d).equals(code.trim())) return true;
        return false;
    }
    public static String otpauthUrl(String secret, String account) {
        String label = URLEncoder.encode("CyberShield AI:" + account, StandardCharsets.UTF_8);
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=CyberShield%20AI&algorithm=SHA1&digits=6&period=30";
    }
}
