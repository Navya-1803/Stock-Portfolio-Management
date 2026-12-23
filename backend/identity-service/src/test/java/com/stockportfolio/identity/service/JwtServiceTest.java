package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

class JwtServiceTest {

    private static final String SECRET = "jwt-unit-test-signing-key-at-least-32-bytes";
    private static final String OTHER_SECRET = "another-signing-key-at-least-32-bytes-long";

    @Test
    void generateAccessTokenIncludesSubjectClaimsAndTimestamps() {
        JwtService jwtService = jwtService(SECRET, 900);
        String token = jwtService.generateAccessToken(user());

        assertEquals(3, token.split("\\.").length);

        Claims claims = jwtService.parseAccessToken(token);
        assertAll(
                () -> assertEquals("42", claims.getSubject()),
                () -> assertEquals("utakarsh@example.com", claims.get("email", String.class)),
                () -> assertEquals("USER", claims.get("role", String.class)),
                () -> assertNotNull(claims.getIssuedAt()),
                () -> assertNotNull(claims.getExpiration())
        );
    }

    @Test
    void verifyTokenSignature() {
        JwtService jwtService = jwtService(SECRET, 900);
        String token = jwtService.generateAccessToken(user());

        assertNotNull(jwtService.parseAccessToken(token));
        assertThrows(SignatureException.class, () -> jwtService(OTHER_SECRET, 900).parseAccessToken(token));
    }

    @Test
    void verifyExpirationMatchesConfiguredExpiry() {
        JwtService jwtService = jwtService(SECRET, 300);
        Instant before = Instant.now();
        Claims claims = jwtService.parseAccessToken(jwtService.generateAccessToken(user()));
        Instant after = Instant.now();

        assertAll(
                () -> assertEquals(300,
                        (claims.getExpiration().getTime() - claims.getIssuedAt().getTime()) / 1000),
                () -> assertTrue(!claims.getExpiration().toInstant().isBefore(before.plusSeconds(299))),
                () -> assertTrue(!claims.getExpiration().toInstant().isAfter(after.plusSeconds(301)))
        );
    }

    @Test
    void malformedTokenIsRejected() {
        JwtService jwtService = jwtService(SECRET, 900);

        assertThrows(JwtException.class, () -> jwtService.parseAccessToken("not-a-jwt"));
        assertThrows(JwtException.class, () -> jwtService.parseAccessToken("a.b.c"));
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService jwtService = jwtService(SECRET, -10);
        String expiredToken = jwtService.generateAccessToken(user());

        assertThrows(ExpiredJwtException.class, () -> jwtService.parseAccessToken(expiredToken));
    }

    @Test
    void missingOrWeakSecretIsRejected() {
        assertThrows(IllegalStateException.class, () -> jwtService(null, 900));
        assertThrows(IllegalStateException.class, () -> jwtService("   ", 900));
        assertThrows(IllegalStateException.class, () -> jwtService("too-short-secret", 900));
    }

    @Test
    void tamperedSignatureIsRejected() {
        JwtService jwtService = jwtService(SECRET, 900);
        String[] parts = jwtService.generateAccessToken(user()).split("\\.");
        char first = parts[2].charAt(0);
        String alteredSignature = (first == 'A' ? 'B' : 'A') + parts[2].substring(1);
        String tampered = parts[0] + "." + parts[1] + "." + alteredSignature;

        assertThrows(SignatureException.class, () -> jwtService.parseAccessToken(tampered));
    }

    @Test
    void tokenSignedWithDifferentKeyUsingSameClaimShapeIsRejected() {
        JwtService jwtService = jwtService(SECRET, 900);
        String foreignToken = Jwts.builder()
                .subject("42")
                .claim("email", "utakarsh@example.com")
                .claim("role", "USER")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(900)))
                .signWith(Keys.hmacShaKeyFor(OTHER_SECRET.getBytes(StandardCharsets.UTF_8)))
                .compact();

        assertThrows(SignatureException.class, () -> jwtService.parseAccessToken(foreignToken));
    }

    private JwtService jwtService(String secret, long expirySeconds) {
        JwtProperties properties = new JwtProperties();
        properties.setSecret(secret);
        properties.setAccessTokenExpirySeconds(expirySeconds);
        return new JwtService(properties);
    }

    private User user() {
        User user = new User();
        ReflectionTestUtils.setField(user, "id", 42L);
        user.setName("Utakarsh Jain");
        user.setEmail("utakarsh@example.com");
        user.setRole(Role.USER);
        return user;
    }
}
