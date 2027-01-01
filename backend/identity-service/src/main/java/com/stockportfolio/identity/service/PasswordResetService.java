package com.stockportfolio.identity.service;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.dto.ForgotPasswordRequest;
import com.stockportfolio.identity.dto.ForgotPasswordResponse;
import com.stockportfolio.identity.dto.ResetPasswordRequest;
import com.stockportfolio.identity.dto.ResetPasswordResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.exception.InvalidNewPasswordException;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class PasswordResetService {

    private static final String GENERIC_RESPONSE =
            "If an eligible account exists, a password reset link "
            + "will be sent to the registered email address.";

    private final UserRepository userRepository;

    private final AccountSecurityTokenService tokenService;

    private final ApplicationEventPublisher eventPublisher;

    private final PasswordEncoder passwordEncoder;

    private final RefreshTokenService refreshTokenService;

    public PasswordResetService(
            UserRepository userRepository,
            AccountSecurityTokenService tokenService,
            ApplicationEventPublisher eventPublisher,
            PasswordEncoder passwordEncoder,
            RefreshTokenService refreshTokenService) {

        this.userRepository = userRepository;
        this.tokenService = tokenService;
        this.eventPublisher = eventPublisher;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenService = refreshTokenService;
    }

    // Process the forgot password request
    @Transactional
    public ForgotPasswordResponse forgotPassword(
            ForgotPasswordRequest request) {

        Optional<User> optionalUser =
                userRepository.findByEmailForUpdate(
                        request.getEmail().trim()
                );

        if (optionalUser.isPresent()) {

            User user = optionalUser.get();

            // Only active accounts are eligible for password reset
            if (user.getStatus() == UserStatus.ACTIVE) {

                String rawToken = tokenService.issueToken(
                        user.getId(),
                        TokenPurpose.PASSWORD_RESET
                );

                // Publish an event requesting password reset email delivery
                eventPublisher.publishEvent(
                        new AccountSecurityEmailRequested(
                                user.getId(),
                                user.getEmail(),
                                rawToken,
                                TokenPurpose.PASSWORD_RESET
                        )
                );
            }
        }

        // Return the same response regardless of account existence
        return ForgotPasswordResponse.builder()
                .message(GENERIC_RESPONSE)
                .build();
    }

    // Validate the reset token and update the user's password
    @Transactional
    public ResetPasswordResponse resetPassword(
            ResetPasswordRequest request) {

        validateNewPassword(request.getNewPassword());

        // Validate and consume the password reset token
        User user = tokenService.consumeToken(
                request.getToken(),
                TokenPurpose.PASSWORD_RESET
        );

        // Prevent password reset for inactive or blocked accounts
        if (user.getStatus() != UserStatus.ACTIVE) {

            throw new InvalidAccountSecurityTokenException();
        }

        // Generate the BCrypt hash of the new password
        String encodedPassword = passwordEncoder.encode(
                request.getNewPassword()
        );

        // Update the user's password
        user.setPassword(encodedPassword);

        // Increment session version to invalidate previously issued access tokens
        user.setSessionVersion(
                user.getSessionVersion() + 1
        );

        userRepository.save(user);

        // Revoke all existing refresh sessions
        refreshTokenService.revokeAllForUser(user.getId());

        return ResetPasswordResponse.builder()
                .message("Password has been reset successfully")
                .build();
    }

    // Validate password length before BCrypt encoding
    private void validateNewPassword(String password) {

        if (password == null
                || password.isBlank()
                || password.length() < 8
                || password.getBytes(StandardCharsets.UTF_8).length > 72) {

            throw new InvalidNewPasswordException();
        }
    }
}