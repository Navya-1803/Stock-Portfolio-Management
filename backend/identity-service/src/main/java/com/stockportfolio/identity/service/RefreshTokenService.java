package com.stockportfolio.identity.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;

import org.springframework.stereotype.Service;

import com.stockportfolio.identity.config.RefreshTokenProperties;
import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.InvalidRefreshTokenException;
import com.stockportfolio.identity.repository.RefreshTokenRepository;

@Service
public class RefreshTokenService {

    private static final int TOKEN_BYTES = 32;

    private final RefreshTokenRepository refreshTokenRepository;
    private final SecureRandom secureRandom = new SecureRandom();
    private final long expiryDays;

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository,
                               RefreshTokenProperties properties) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.expiryDays = properties.getExpiryDays();
    }

    public String generateAndPersist(User user) {
        byte[] randomBytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(randomBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(hash(rawToken));
        refreshToken.setExpiresAt(LocalDateTime.now().plusDays(expiryDays));
        refreshToken.setRevoked(false);
        refreshTokenRepository.save(refreshToken);

        return rawToken;
    }

    public User validateAndGetUser(String rawToken) {
        if (rawToken == null || rawToken.isBlank() || isJwtFormat(rawToken)) {
            throw new InvalidRefreshTokenException();
        }

        RefreshToken stored = refreshTokenRepository.findByTokenHash(hash(rawToken))
                .orElseThrow(InvalidRefreshTokenException::new);

        if (stored.isRevoked() || stored.getExpiresAt() == null
                || !stored.getExpiresAt().isAfter(LocalDateTime.now())) {
            throw new InvalidRefreshTokenException();
        }

        User user = stored.getUser();
        if (user == null || user.getStatus() != UserStatus.ACTIVE) {
            throw new InvalidRefreshTokenException();
        }
        return user;
    }

    public String hash(String rawToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    private boolean isJwtFormat(String token) {
        return token.startsWith("eyJ") && token.split("\\.").length == 3;
    }
}
