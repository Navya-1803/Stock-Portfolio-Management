package com.stockportfolio.identity.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.annotation.Propagation;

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

    public record RotationResult(User user, String rawRefreshToken) {
    }

    public String generateAndPersist(User user) {
        String rawToken = generateRawToken();

        RefreshToken refreshToken = newToken(user, rawToken);
        refreshTokenRepository.save(refreshToken);

        return rawToken;
    }

    @Transactional
    public RotationResult rotate(String rawToken) {
        if (rawToken == null || rawToken.isBlank() || isJwtFormat(rawToken)) {
            throw new InvalidRefreshTokenException();
        }

        RefreshToken stored = refreshTokenRepository.findByTokenHashForUpdate(hash(rawToken))
                .orElseThrow(InvalidRefreshTokenException::new);

        if (stored.isRevoked() || stored.getExpiresAt() == null
                || !stored.getExpiresAt().isAfter(LocalDateTime.now())) {
            throw new InvalidRefreshTokenException();
        }

        User user = stored.getUser();
        // Only active and verified users can refresh their sessions
        if (user == null
                || user.getStatus() != UserStatus.ACTIVE
                || !user.isEmailVerified()) {
            throw new InvalidRefreshTokenException();
        }

        stored.setRevoked(true);

        String newRawToken = generateRawToken();
        refreshTokenRepository.saveAndFlush(newToken(user, newRawToken));

        return new RotationResult(user, newRawToken);
    }

    @Transactional
    public void revoke(String rawToken, Long userId) {
        if (rawToken == null || rawToken.isBlank() || isJwtFormat(rawToken) || userId == null) {
            throw new InvalidRefreshTokenException();
        }

        RefreshToken stored = refreshTokenRepository.findByTokenHashForUpdate(hash(rawToken))
                .orElseThrow(InvalidRefreshTokenException::new);

        User user = stored.getUser();
        if (user == null || !userId.equals(user.getId())) {
            throw new InvalidRefreshTokenException();
        }

        stored.setRevoked(true);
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

    private String generateRawToken() {
        byte[] randomBytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    private RefreshToken newToken(User user, String rawToken) {
        RefreshToken token = new RefreshToken();
        token.setUser(user);
        token.setTokenHash(hash(rawToken));
        token.setExpiresAt(LocalDateTime.now().plusDays(expiryDays));
        token.setRevoked(false);
        return token;
    }

    private boolean isJwtFormat(String token) {
        return token.startsWith("eyJ") && token.split("\\.").length == 3;
    }

    // Revoke all existing refresh sessions belonging to the user
    @Transactional(propagation = Propagation.MANDATORY)
    public void revokeAllForUser(Long userId) {

        refreshTokenRepository.revokeAllByUserId(userId);
    }
}
