package com.cybershield.common;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@Component
public class Jwt {
    private final Algorithm alg;
    public Jwt(@Value("${jwt.secret}") String secret) { this.alg = Algorithm.HMAC256(secret); }
    public String sign(String uid, String role) {
        return JWT.create().withSubject(uid).withClaim("role", role).withJWTId(UUID.randomUUID().toString())
                .withIssuedAt(Instant.now()).withExpiresAt(Instant.now().plus(24, ChronoUnit.HOURS))
                .sign(alg);
    }
    public String jti(String token) { DecodedJWT d = verify(token); return d == null ? null : d.getId(); }
    public DecodedJWT verify(String token) {
        try { return JWT.require(alg).build().verify(token); } catch (Exception e) { return null; }
    }
    public String uid(String token) { DecodedJWT d = verify(token); return d == null ? null : d.getSubject(); }
    public String role(String token) { DecodedJWT d = verify(token); return d == null ? null : d.getClaim("role").asString(); }
}
