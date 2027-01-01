package com.stockportfolio.identity.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.config.AccountSecurityTokenProperties;
import com.stockportfolio.identity.entity.AccountSecurityToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.exception.UserNotFoundException;
import com.stockportfolio.identity.repository.AccountSecurityTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class AccountSecurityTokenService {

    private static final int TOKEN_BYTES = 32;

    private final AccountSecurityTokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final AccountSecurityTokenProperties properties;

    private final SecureRandom secureRandom = new SecureRandom();

    public AccountSecurityTokenService(
            AccountSecurityTokenRepository tokenRepository,
            UserRepository userRepository,
            AccountSecurityTokenProperties properties) {

        this.tokenRepository = tokenRepository;
        this.userRepository = userRepository;
        this.properties = properties;
    }

    // Generate and persist a new account security token
    @Transactional(propagation = Propagation.MANDATORY)
    public String issueToken(Long userId, TokenPurpose purpose) {

        User user = userRepository.findByIdForUpdate(userId)
                .orElseThrow(() -> new UserNotFoundException(userId));

        LocalDateTime now = LocalDateTime.now();

        // Revoke previous outstanding tokens of the same purpose
        revokeOutstandingTokens(userId, purpose, now);

        String rawToken = generateRawToken();

        AccountSecurityToken token = new AccountSecurityToken();

        token.setUser(user);
        token.setTokenHash(hash(rawToken));
        token.setPurpose(purpose);
        token.setCreatedAt(now);
        token.setExpiresAt(
                now.plusMinutes(getExpiryMinutes(purpose))
        );

        tokenRepository.save(token);

        return rawToken;
    }

    // Validate and consume a single-use security token
    @Transactional(propagation = Propagation.MANDATORY)
    public User consumeToken(String rawToken, TokenPurpose purpose) {

        if (rawToken == null
                || !rawToken.matches("[A-Za-z0-9_-]{43}")) {

            throw new InvalidAccountSecurityTokenException();
        }

        String tokenHash = hash(rawToken);

        Long userId = tokenRepository
                .findUserIdByTokenHashAndPurpose(tokenHash, purpose)
                .orElseThrow(InvalidAccountSecurityTokenException::new);

        // Acquire the user lock before acquiring the token lock
        User user = userRepository.findByIdForUpdate(userId)
                .orElseThrow(InvalidAccountSecurityTokenException::new);

        AccountSecurityToken token = tokenRepository
                .findByTokenHashAndPurposeForUpdate(tokenHash, purpose)
                .orElseThrow(InvalidAccountSecurityTokenException::new);

        LocalDateTime now = LocalDateTime.now();

        // Reject expired, used or revoked tokens
        if (token.getUsedAt() != null
                || token.getRevokedAt() != null
                || !token.getExpiresAt().isAfter(now)) {

            throw new InvalidAccountSecurityTokenException();
        }

        // Mark the token as consumed
        token.setUsedAt(now);

        return user;
    }

    // Revoke all previous outstanding tokens of the same purpose
    private void revokeOutstandingTokens(
            Long userId,
            TokenPurpose purpose,
            LocalDateTime now) {

        List<AccountSecurityToken> tokens =
                tokenRepository.findOutstandingTokensForUpdate(
                        userId, purpose
                );

        for (AccountSecurityToken token : tokens) {
            token.setRevokedAt(now);
        }
    }

    // Determine expiry based on the token purpose
    private long getExpiryMinutes(TokenPurpose purpose) {

        return switch (purpose) {

            case PASSWORD_RESET ->
                    properties.getPasswordResetExpiryMinutes();

            case EMAIL_VERIFICATION ->
                    properties.getEmailVerificationExpiryMinutes();
        };
    }

    // Generate a cryptographically secure random token
    private String generateRawToken() {

        byte[] randomBytes = new byte[TOKEN_BYTES];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }

    // Generate the SHA-256 hash of the raw token
    public String hash(String rawToken) {

        try {

            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));

            return HexFormat.of().formatHex(digest);

        } catch (NoSuchAlgorithmException ex) {

            throw new IllegalStateException(
                    "SHA-256 algorithm unavailable", ex
            );
        }
    }
}