package com.stockportfolio.identity.service;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.stereotype.Service;

import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.entity.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey signingKey;

    private final long accessTokenExpirySeconds;

    private final JwtParser jwtParser;

    public JwtService(JwtProperties properties) {

        String secret = properties.getSecret();

        if (secret == null || secret.isBlank()) {

            throw new IllegalStateException(
                    "JWT secret must be configured via the JWT_SECRET environment variable"
            );
        }

        byte[] secretBytes =
                secret.getBytes(StandardCharsets.UTF_8);

        if (secretBytes.length < MIN_SECRET_BYTES) {

            throw new IllegalStateException(
                    "JWT secret must be at least 32 bytes for HS256 signing"
            );
        }

        this.signingKey = Keys.hmacShaKeyFor(secretBytes);

        this.accessTokenExpirySeconds =
                properties.getAccessTokenExpirySeconds();

        this.jwtParser = Jwts.parser()
                .verifyWith(signingKey)
                .build();
    }

    // Generate JWT access token with user identity and session version

    public String generateAccessToken(User user) {

        Instant now = Instant.now();

        return Jwts.builder()
                .subject(String.valueOf(user.getId()))
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .claim("sessionVersion", user.getSessionVersion())
                .issuedAt(Date.from(now))
                .expiration(
                        Date.from(now.plusSeconds(accessTokenExpirySeconds))
                )
                .signWith(signingKey)
                .compact();
    }

    // Validate the signature and parse JWT claims

    public Claims parseAccessToken(String token) {

        return jwtParser.parseSignedClaims(token)
                .getPayload();
    }

    // Validate that the token belongs to the current user session version

    public boolean isCurrentSession(Claims claims, User user) {

        Object version = claims.get("sessionVersion");

        // Support older tokens only until the first password reset

        if (version == null) {

            return user.getSessionVersion() == 0L;
        }

        // Reject unexpected claim types

        if (!(version instanceof Integer)
                && !(version instanceof Long)) {

            return false;
        }

        long tokenVersion = ((Number) version).longValue();

        return tokenVersion == user.getSessionVersion();
    }

    public long getAccessTokenExpirySeconds() {

        return accessTokenExpirySeconds;
    }
}