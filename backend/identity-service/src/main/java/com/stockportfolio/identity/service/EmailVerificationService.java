package com.stockportfolio.identity.service;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.dto.VerifyEmailRequest;
import com.stockportfolio.identity.dto.VerifyEmailResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class EmailVerificationService {

    private final AccountSecurityTokenService tokenService;

    private final UserRepository userRepository;

    public EmailVerificationService(
            AccountSecurityTokenService tokenService,
            UserRepository userRepository) {

        this.tokenService = tokenService;
        this.userRepository = userRepository;
    }

    // Validate the verification token and verify the user's email
    @Transactional
    public VerifyEmailResponse verifyEmail(
            VerifyEmailRequest request) {

        User user = tokenService.consumeToken(
                request.getToken(),
                TokenPurpose.EMAIL_VERIFICATION
        );

        // Prevent verification of inactive or blocked accounts
        if (user.getStatus() != UserStatus.ACTIVE) {

            throw new InvalidAccountSecurityTokenException();
        }

        // Update the email verification status
        user.setEmailVerified(true);

        userRepository.save(user);

        return VerifyEmailResponse.builder()
                .message("Email verified successfully")
                .emailVerified(true)
                .build();
    }
}