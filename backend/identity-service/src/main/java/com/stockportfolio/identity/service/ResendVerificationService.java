package com.stockportfolio.identity.service;

import java.time.LocalDateTime;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.dto.ResendVerificationRequest;
import com.stockportfolio.identity.dto.ResendVerificationResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class ResendVerificationService {

    private static final String RESPONSE_MESSAGE =
            "If an eligible account exists, a verification email will be sent.";

    private static final long RESEND_COOLDOWN_SECONDS = 60;

    private static final long MAX_REQUESTS_PER_HOUR = 5;

    private final UserRepository userRepository;

    private final AccountSecurityTokenService tokenService;

    private final ApplicationEventPublisher eventPublisher;

    private final JdbcTemplate jdbcTemplate;

    public ResendVerificationService(
            UserRepository userRepository,
            AccountSecurityTokenService tokenService,
            ApplicationEventPublisher eventPublisher,
            JdbcTemplate jdbcTemplate) {

        this.userRepository = userRepository;

        this.tokenService = tokenService;

        this.eventPublisher = eventPublisher;

        this.jdbcTemplate = jdbcTemplate;
    }

    // Resend an account verification email

    @Transactional
    public ResendVerificationResponse resendVerification(
            ResendVerificationRequest request) {

        // Lock the user record to prevent concurrent token generation

        User user = userRepository
                .findByEmailForUpdate(request.getEmail())
                .orElse(null);

        // Return a generic response when the account does not exist

        if (user == null) {

            return genericResponse();
        }

        // Prevent token generation for verified or unavailable accounts

        if (user.isEmailVerified()
                || user.getStatus() != UserStatus.ACTIVE) {

            return genericResponse();
        }

        // Prevent excessive verification email requests

        if (isResendLimited(user.getId())) {

            return genericResponse();
        }

        // Generate a new verification token
        // Existing unused tokens of the same purpose are revoked

        String rawToken = tokenService.issueToken(
                user.getId(),
                TokenPurpose.EMAIL_VERIFICATION
        );

        // Publish the email verification event

        eventPublisher.publishEvent(
                new AccountSecurityEmailRequested(
                        user.getId(),
                        user.getEmail(),
                        rawToken,
                        TokenPurpose.EMAIL_VERIFICATION
                )
        );

        return genericResponse();
    }

    // Check the verification token cooldown and hourly limit

    private boolean isResendLimited(Long userId) {

        LocalDateTime now = LocalDateTime.now();

        long recentRequests = countTokensSince(
                userId,
                now.minusSeconds(RESEND_COOLDOWN_SECONDS)
        );

        if (recentRequests > 0) {

            return true;
        }

        long hourlyRequests = countTokensSince(
                userId,
                now.minusHours(1)
        );

        return hourlyRequests >= MAX_REQUESTS_PER_HOUR;
    }

    // Count the verification tokens generated within a given period

    private long countTokensSince(
            Long userId,
            LocalDateTime startTime) {

        Long count = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM account_security_tokens
                WHERE user_id = ?
                  AND purpose = ?
                  AND created_at >= ?
                """,
                Long.class,
                userId,
                TokenPurpose.EMAIL_VERIFICATION.name(),
                startTime
        );

        return count == null ? 0L : count;
    }

    // Return a generic response without exposing account information

    private ResendVerificationResponse genericResponse() {

        return ResendVerificationResponse.builder()
                .message(RESPONSE_MESSAGE)
                .build();
    }
}