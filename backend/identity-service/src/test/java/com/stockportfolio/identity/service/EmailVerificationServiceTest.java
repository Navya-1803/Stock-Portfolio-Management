package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.stockportfolio.identity.dto.VerifyEmailRequest;
import com.stockportfolio.identity.dto.VerifyEmailResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {

    private static final String RAW_TOKEN = "A".repeat(43);

    @Mock
    private AccountSecurityTokenService tokenService;

    @Mock
    private UserRepository userRepository;

    private EmailVerificationService emailVerificationService;

    private VerifyEmailRequest request;

    private User user;

    @BeforeEach
    void setUp() {

        emailVerificationService =
                new EmailVerificationService(
                        tokenService,
                        userRepository
                );

        request = VerifyEmailRequest.builder()
                .token(RAW_TOKEN)
                .build();

        user = new User();

        user.setId(1L);
        user.setEmail("test@example.com");
        user.setStatus(UserStatus.ACTIVE);
        user.setEmailVerified(false);
    }

    @Test
    void verifyEmailUpdatesVerificationStatus() {

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.EMAIL_VERIFICATION))
                .thenReturn(user);

        VerifyEmailResponse response =
                emailVerificationService.verifyEmail(request);

        assertTrue(user.isEmailVerified());

        assertTrue(response.isEmailVerified());

        assertEquals(
                "Email verified successfully",
                response.getMessage()
        );

        verify(userRepository).save(user);
    }

    @Test
    void verifyEmailRejectsInvalidToken() {

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.EMAIL_VERIFICATION))
                .thenThrow(
                        new InvalidAccountSecurityTokenException()
                );

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> emailVerificationService.verifyEmail(request)
        );

        assertFalse(user.isEmailVerified());

        verifyNoInteractions(userRepository);
    }

    @Test
    void verifyEmailRejectsBlockedAccount() {

        user.setStatus(UserStatus.BLOCKED);

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.EMAIL_VERIFICATION))
                .thenReturn(user);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> emailVerificationService.verifyEmail(request)
        );

        assertFalse(user.isEmailVerified());

        verifyNoInteractions(userRepository);
    }

    @Test
    void verifyEmailRejectsInactiveAccount() {

        user.setStatus(UserStatus.INACTIVE);

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.EMAIL_VERIFICATION))
                .thenReturn(user);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> emailVerificationService.verifyEmail(request)
        );

        assertFalse(user.isEmailVerified());

        verifyNoInteractions(userRepository);
    }
}