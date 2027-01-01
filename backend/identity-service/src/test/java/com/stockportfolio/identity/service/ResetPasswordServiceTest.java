package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.stockportfolio.identity.dto.ResetPasswordRequest;
import com.stockportfolio.identity.dto.ResetPasswordResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.exception.InvalidNewPasswordException;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class ResetPasswordServiceTest {

    private static final Long USER_ID = 1L;

    private static final String RAW_TOKEN = "A".repeat(43);

    private static final String NEW_PASSWORD = "NewPassword@123";

    private static final String ENCODED_PASSWORD = "encoded-password";

    @Mock
    private UserRepository userRepository;

    @Mock
    private AccountSecurityTokenService tokenService;

    @Mock
    private ApplicationEventPublisher eventPublisher;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private RefreshTokenService refreshTokenService;

    private PasswordResetService passwordResetService;

    private ResetPasswordRequest request;

    private User user;

    @BeforeEach
    void setUp() {

        passwordResetService = new PasswordResetService(
                userRepository,
                tokenService,
                eventPublisher,
                passwordEncoder,
                refreshTokenService
        );

        request = ResetPasswordRequest.builder()
                .token(RAW_TOKEN)
                .newPassword(NEW_PASSWORD)
                .build();

        user = new User();

        user.setId(USER_ID);
        user.setPassword("old-password-hash");
        user.setStatus(UserStatus.ACTIVE);
        user.setEmailVerified(true);
    }

    @Test
    void resetPasswordUpdatesPasswordAndRevokesSessions() {

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.PASSWORD_RESET))
                .thenReturn(user);

        when(passwordEncoder.encode(NEW_PASSWORD))
                .thenReturn(ENCODED_PASSWORD);

        ResetPasswordResponse response =
                passwordResetService.resetPassword(request);

        assertEquals(
                "Password has been reset successfully",
                response.getMessage()
        );

        assertEquals(
                ENCODED_PASSWORD,
                user.getPassword()
        );

        verify(userRepository).save(user);

        verify(refreshTokenService).revokeAllForUser(USER_ID);
    }

    @Test
    void resetPasswordRejectsInvalidToken() {

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.PASSWORD_RESET))
                .thenThrow(
                        new InvalidAccountSecurityTokenException()
                );

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> passwordResetService.resetPassword(request)
        );

        verifyNoInteractions(
                passwordEncoder,
                userRepository,
                refreshTokenService
        );
    }

    @Test
    void resetPasswordRejectsBlockedUser() {

        user.setStatus(UserStatus.BLOCKED);

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.PASSWORD_RESET))
                .thenReturn(user);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> passwordResetService.resetPassword(request)
        );

        assertEquals("old-password-hash", user.getPassword());

        verifyNoInteractions(
                passwordEncoder,
                userRepository,
                refreshTokenService
        );
    }

    @Test
    void resetPasswordRejectsShortPassword() {

        request.setNewPassword("abc");

        assertThrows(
                InvalidNewPasswordException.class,
                () -> passwordResetService.resetPassword(request)
        );

        verifyNoInteractions(
                tokenService,
                passwordEncoder,
                userRepository,
                refreshTokenService
        );
    }

    @Test
    void resetPasswordRejectsPasswordExceedingBcryptLimit() {

        request.setNewPassword("é".repeat(40));

        assertThrows(
                InvalidNewPasswordException.class,
                () -> passwordResetService.resetPassword(request)
        );

        verifyNoInteractions(
                tokenService,
                passwordEncoder,
                userRepository,
                refreshTokenService
        );
    }

    @Test
    void resetPasswordDoesNotVerifyUnverifiedUser() {

        user.setEmailVerified(false);

        when(tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.PASSWORD_RESET))
                .thenReturn(user);

        when(passwordEncoder.encode(NEW_PASSWORD))
                .thenReturn(ENCODED_PASSWORD);

        passwordResetService.resetPassword(request);

        assertFalse(user.isEmailVerified());

        verify(userRepository).save(user);

        verify(refreshTokenService).revokeAllForUser(USER_ID);
    }
}