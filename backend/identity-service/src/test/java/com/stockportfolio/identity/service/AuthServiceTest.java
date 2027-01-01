package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.dto.LoginRequest;
import com.stockportfolio.identity.dto.LoginResponse;
import com.stockportfolio.identity.dto.LogoutRequest;
import com.stockportfolio.identity.dto.LogoutResponse;
import com.stockportfolio.identity.dto.RefreshRequest;
import com.stockportfolio.identity.dto.RefreshResponse;
import com.stockportfolio.identity.dto.RegisterRequest;
import com.stockportfolio.identity.dto.RegisterResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.exception.EmailAlreadyExistsException;
import com.stockportfolio.identity.exception.EmailNotVerifiedException;
import com.stockportfolio.identity.exception.InvalidCredentialsException;
import com.stockportfolio.identity.exception.InvalidRefreshTokenException;
import com.stockportfolio.identity.repository.UserRepository;

import io.jsonwebtoken.Claims;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    private static final LocalDateTime CREATED_AT =
            LocalDateTime.of(2026, 12, 21, 10, 0);

    private static final String TEST_SECRET =
            "unit-test-jwt-signing-key-at-least-32-bytes";

    private static final long EXPIRY_SECONDS = 900;

    private static final String RAW_PASSWORD =
            "StrongPassword@123";

    @Mock
    private UserRepository userRepository;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private AccountSecurityTokenService tokenService;

    @Mock
    private ApplicationEventPublisher eventPublisher;

    private BCryptPasswordEncoder passwordEncoder;

    private JwtService jwtService;

    private AuthService authService;

    @BeforeEach
    void setUp() {

        passwordEncoder = new BCryptPasswordEncoder();

        JwtProperties properties = new JwtProperties();

        properties.setSecret(TEST_SECRET);
        properties.setAccessTokenExpirySeconds(EXPIRY_SECONDS);

        jwtService = new JwtService(properties);

        authService = new AuthService(
                userRepository,
                passwordEncoder,
                jwtService,
                refreshTokenService,
                tokenService,
                eventPublisher
        );
    }

    @Test
    void registerSavesUserWithBcryptHashAndDefaults() {

        RegisterRequest request = RegisterRequest.builder()
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .password(RAW_PASSWORD)
                .build();

        when(userRepository.existsByEmail(request.getEmail()))
                .thenReturn(false);

        when(userRepository.save(any(User.class)))
                .thenAnswer(invocation -> {

                    User user = invocation.getArgument(0);

                    ReflectionTestUtils.setField(user, "id", 1L);

                    ReflectionTestUtils.setField(
                            user, "createdAt", CREATED_AT
                    );

                    return user;
                });

        when(tokenService.issueToken(
                1L, TokenPurpose.EMAIL_VERIFICATION))
                .thenReturn("A".repeat(43));

        RegisterResponse response = authService.register(request);

        ArgumentCaptor<User> userCaptor =
                ArgumentCaptor.forClass(User.class);

        verify(userRepository).save(userCaptor.capture());

        User saved = userCaptor.getValue();

        assertAll(
                () -> assertNotEquals(
                        request.getPassword(), saved.getPassword()),

                () -> assertTrue(passwordEncoder.matches(
                        request.getPassword(), saved.getPassword())),

                () -> assertEquals(Role.USER, saved.getRole()),

                () -> assertEquals(
                        UserStatus.ACTIVE, saved.getStatus()),

                () -> assertEquals("Utakarsh Jain", saved.getName()),

                () -> assertEquals(
                        "utakarsh@example.com", saved.getEmail()),

                () -> assertEquals(1L, response.getId()),

                () -> assertEquals("Utakarsh Jain", response.getName()),

                () -> assertEquals(
                        "utakarsh@example.com", response.getEmail()),

                () -> assertEquals(Role.USER, response.getRole()),

                () -> assertEquals(
                        UserStatus.ACTIVE, response.getStatus()),

                () -> assertEquals(CREATED_AT, response.getCreatedAt())
        );

        assertNotNull(saved.getPassword());

        assertEquals(false, saved.isEmailVerified());

        assertEquals(false, response.isEmailVerified());

        ArgumentCaptor<AccountSecurityEmailRequested> eventCaptor =
                ArgumentCaptor.forClass(
                        AccountSecurityEmailRequested.class
                );

        verify(eventPublisher).publishEvent(eventCaptor.capture());

        AccountSecurityEmailRequested event = eventCaptor.getValue();

        assertEquals(1L, event.userId());

        assertEquals(request.getEmail(), event.email());

        assertEquals(
                TokenPurpose.EMAIL_VERIFICATION,
                event.purpose()
        );
    }

    @Test
    void registerRejectsDuplicateEmailAndDoesNotSave() {

        RegisterRequest request = RegisterRequest.builder()
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .password(RAW_PASSWORD)
                .build();

        when(userRepository.existsByEmail(request.getEmail()))
                .thenReturn(true);

        assertThrows(
                EmailAlreadyExistsException.class,
                () -> authService.register(request)
        );

        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void loginSucceedsForActiveUserAndReturnsValidJwtAndRefreshToken() {

        String hash = passwordEncoder.encode(RAW_PASSWORD);

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(
                        user(hash, UserStatus.ACTIVE, Role.USER)
                ));

        when(refreshTokenService.generateAndPersist(any(User.class)))
                .thenReturn("raw-refresh-token");

        LoginResponse response = authService.login(
                LoginRequest.builder()
                        .email("utakarsh@example.com")
                        .password(RAW_PASSWORD)
                        .build()
        );

        Claims claims =
                jwtService.parseAccessToken(response.getAccessToken());

        assertAll(
                () -> assertEquals("Bearer", response.getTokenType()),

                () -> assertEquals(
                        EXPIRY_SECONDS, response.getExpiresIn()),

                () -> assertEquals(
                        "raw-refresh-token", response.getRefreshToken()),

                () -> assertEquals(1L, response.getUser().getId()),

                () -> assertEquals(
                        "Utakarsh Jain", response.getUser().getName()),

                () -> assertEquals(
                        "utakarsh@example.com",
                        response.getUser().getEmail()),

                () -> assertEquals(
                        Role.USER, response.getUser().getRole()),

                () -> assertEquals("1", claims.getSubject()),

                () -> assertEquals(
                        "utakarsh@example.com",
                        claims.get("email", String.class)),

                () -> assertEquals(
                        "USER", claims.get("role", String.class)),

                () -> assertNotNull(claims.getIssuedAt()),

                () -> assertNotNull(claims.getExpiration()),

                () -> assertEquals(
                        EXPIRY_SECONDS,
                        (claims.getExpiration().getTime()
                                - claims.getIssuedAt().getTime()) / 1000)
        );
    }

    @Test
    void loginRejectsUnknownEmail() {

        when(userRepository.findByEmailForUpdate(
                "missing@example.com"))
                .thenReturn(Optional.empty());

        InvalidCredentialsException ex = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest("missing@example.com", RAW_PASSWORD)
                )
        );

        assertEquals("Invalid email or password", ex.getMessage());
    }

    @Test
    void loginRejectsIncorrectPasswordAgainstBcryptHash() {

        String hash = passwordEncoder.encode(RAW_PASSWORD);

        assertTrue(passwordEncoder.matches(RAW_PASSWORD, hash));

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(
                        user(hash, UserStatus.ACTIVE, Role.USER)
                ));

        InvalidCredentialsException ex = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest(
                                "utakarsh@example.com",
                                "WrongPassword@123"
                        )
                )
        );

        assertEquals("Invalid email or password", ex.getMessage());
    }

    @Test
    void loginRejectsInactiveUserEvenWithValidPassword() {

        String hash = passwordEncoder.encode(RAW_PASSWORD);

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(
                        user(hash, UserStatus.INACTIVE, Role.USER)
                ));

        InvalidCredentialsException ex = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest("utakarsh@example.com", RAW_PASSWORD)
                )
        );

        assertEquals("Invalid email or password", ex.getMessage());

        verify(refreshTokenService, never())
                .generateAndPersist(any());
    }

    @Test
    void loginRejectsBlockedUserEvenWithValidPassword() {

        String hash = passwordEncoder.encode(RAW_PASSWORD);

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(
                        user(hash, UserStatus.BLOCKED, Role.USER)
                ));

        InvalidCredentialsException ex = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest("utakarsh@example.com", RAW_PASSWORD)
                )
        );

        assertEquals("Invalid email or password", ex.getMessage());

        verify(refreshTokenService, never())
                .generateAndPersist(any());
    }

    @Test
    void loginFailureMessageDoesNotRevealWhetherEmailOrPasswordWasWrong() {

        when(userRepository.findByEmailForUpdate(
                "missing@example.com"))
                .thenReturn(Optional.empty());

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(
                        user(
                                passwordEncoder.encode(RAW_PASSWORD),
                                UserStatus.BLOCKED,
                                Role.USER
                        )
                ));

        String unknownEmailMessage = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest("missing@example.com", RAW_PASSWORD)
                )
        ).getMessage();

        String badPasswordMessage = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest(
                                "utakarsh@example.com",
                                "WrongPassword@123"
                        )
                )
        ).getMessage();

        String blockedMessage = assertThrows(
                InvalidCredentialsException.class,
                () -> authService.login(
                        loginRequest("utakarsh@example.com", RAW_PASSWORD)
                )
        ).getMessage();

        assertEquals(unknownEmailMessage, badPasswordMessage);

        assertEquals(unknownEmailMessage, blockedMessage);
    }

    @Test
    void refreshRotatesTokenAndReturnsNewAccessTokenAndRefreshToken() {

        User active = user(
                passwordEncoder.encode(RAW_PASSWORD),
                UserStatus.ACTIVE,
                Role.USER
        );

        when(refreshTokenService.rotate("raw-refresh-token"))
                .thenReturn(
                        new RefreshTokenService.RotationResult(
                                active, "rotated-refresh-token"
                        )
                );

        RefreshResponse response = authService.refresh(
                RefreshRequest.builder()
                        .refreshToken("raw-refresh-token")
                        .build()
        );

        Claims claims =
                jwtService.parseAccessToken(response.getAccessToken());

        assertAll(
                () -> assertEquals("Bearer", response.getTokenType()),

                () -> assertEquals(
                        EXPIRY_SECONDS, response.getExpiresIn()),

                () -> assertEquals(
                        "rotated-refresh-token",
                        response.getRefreshToken()),

                () -> assertEquals("1", claims.getSubject()),

                () -> assertEquals(
                        "utakarsh@example.com",
                        claims.get("email", String.class)),

                () -> assertEquals(
                        "USER", claims.get("role", String.class))
        );
    }

    @Test
    void refreshRejectsInvalidRefreshToken() {

        when(refreshTokenService.rotate("bad-token"))
                .thenThrow(new InvalidRefreshTokenException());

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> authService.refresh(
                        RefreshRequest.builder()
                                .refreshToken("bad-token")
                                .build()
                )
        );
    }

    @Test
    void logoutRevokesTokenForAuthenticatedUserAndReturnsSuccessMessage() {

        LogoutResponse response = authService.logout(
                LogoutRequest.builder()
                        .refreshToken("own-refresh-token")
                        .build(),
                1L
        );

        assertEquals(
                "Logged out successfully",
                response.getMessage()
        );

        verify(refreshTokenService)
                .revoke("own-refresh-token", 1L);
    }

    @Test
    void logoutPropagatesInvalidRefreshTokenException() {

        org.mockito.Mockito.doThrow(new InvalidRefreshTokenException())
                .when(refreshTokenService)
                .revoke("other-users-token", 1L);

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> authService.logout(
                        LogoutRequest.builder()
                                .refreshToken("other-users-token")
                                .build(),
                        1L
                )
        );
    }

    @Test
    void loginRejectsUnverifiedUser() {

        User user = user(
                passwordEncoder.encode(RAW_PASSWORD),
                UserStatus.ACTIVE,
                Role.USER
        );

        user.setEmailVerified(false);

        when(userRepository.findByEmailForUpdate(
                "utakarsh@example.com"))
                .thenReturn(Optional.of(user));

        assertThrows(
                EmailNotVerifiedException.class,
                () -> authService.login(
                        loginRequest("utakarsh@example.com", RAW_PASSWORD)
                )
        );

        verify(refreshTokenService, never())
                .generateAndPersist(any(User.class));
    }

    private LoginRequest loginRequest(String email, String password) {

        return LoginRequest.builder()
                .email(email)
                .password(password)
                .build();
    }

    private User user(
            String passwordHash,
            UserStatus status,
            Role role) {

        User user = new User();

        ReflectionTestUtils.setField(user, "id", 1L);

        user.setName("Utakarsh Jain");
        user.setEmail("utakarsh@example.com");
        user.setPassword(passwordHash);
        user.setRole(role);
        user.setStatus(status);
        user.setEmailVerified(true);

        return user;
    }
}