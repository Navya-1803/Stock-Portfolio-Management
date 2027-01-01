package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.stockportfolio.identity.dto.ForgotPasswordRequest;
import com.stockportfolio.identity.dto.ForgotPasswordResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    private static final Long USER_ID = 1L;

    private static final String EMAIL = "test@example.com";

    private static final String RAW_TOKEN = "A".repeat(43);

    private static final String GENERIC_RESPONSE =
            "If an eligible account exists, a password reset link "
            + "will be sent to the registered email address.";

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

    private ForgotPasswordRequest request;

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

        request = ForgotPasswordRequest.builder()
                .email(EMAIL)
                .build();

        user = new User();

        user.setId(USER_ID);
        user.setEmail(EMAIL);
        user.setStatus(UserStatus.ACTIVE);
        user.setEmailVerified(true);
    }

    @Test
    void forgotPasswordGeneratesTokenForActiveUser() {

        when(userRepository.findByEmailForUpdate(EMAIL))
                .thenReturn(Optional.of(user));

        when(tokenService.issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET))
                .thenReturn(RAW_TOKEN);

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        assertEquals(
                GENERIC_RESPONSE,
                response.getMessage()
        );

        verify(tokenService).issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET
        );

        ArgumentCaptor<AccountSecurityEmailRequested> captor =
                ArgumentCaptor.forClass(
                        AccountSecurityEmailRequested.class
                );

        verify(eventPublisher).publishEvent(captor.capture());

        AccountSecurityEmailRequested event = captor.getValue();

        assertEquals(USER_ID, event.userId());

        assertEquals(EMAIL, event.email());

        assertEquals(RAW_TOKEN, event.rawToken());

        assertEquals(
                TokenPurpose.PASSWORD_RESET,
                event.purpose()
        );
    }

    @Test
    void forgotPasswordReturnsGenericResponseForUnknownEmail() {

        when(userRepository.findByEmailForUpdate(EMAIL))
                .thenReturn(Optional.empty());

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        assertEquals(
                GENERIC_RESPONSE,
                response.getMessage()
        );

        verifyNoInteractions(tokenService, eventPublisher);
    }

    @Test
    void forgotPasswordDoesNotGenerateTokenForBlockedUser() {

        user.setStatus(UserStatus.BLOCKED);

        when(userRepository.findByEmailForUpdate(EMAIL))
                .thenReturn(Optional.of(user));

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        assertEquals(
                GENERIC_RESPONSE,
                response.getMessage()
        );

        verifyNoInteractions(tokenService, eventPublisher);
    }

    @Test
    void forgotPasswordDoesNotGenerateTokenForInactiveUser() {

        user.setStatus(UserStatus.INACTIVE);

        when(userRepository.findByEmailForUpdate(EMAIL))
                .thenReturn(Optional.of(user));

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        assertEquals(
                GENERIC_RESPONSE,
                response.getMessage()
        );

        verifyNoInteractions(tokenService, eventPublisher);
    }

    @Test
    void forgotPasswordAllowsActiveUnverifiedUser() {

        user.setEmailVerified(false);

        when(userRepository.findByEmailForUpdate(EMAIL))
                .thenReturn(Optional.of(user));

        when(tokenService.issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET))
                .thenReturn(RAW_TOKEN);

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        assertEquals(
                GENERIC_RESPONSE,
                response.getMessage()
        );

        verify(tokenService).issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET
        );

        verify(eventPublisher).publishEvent(
                any(AccountSecurityEmailRequested.class)
        );
    }
}