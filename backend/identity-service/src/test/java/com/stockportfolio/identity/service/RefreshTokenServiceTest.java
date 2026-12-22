package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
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
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.config.RefreshTokenProperties;
import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.InvalidRefreshTokenException;
import com.stockportfolio.identity.repository.RefreshTokenRepository;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    private static final long EXPIRY_DAYS = 7;

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    private RefreshTokenService refreshTokenService;

    @BeforeEach
    void setUp() {
        RefreshTokenProperties properties = new RefreshTokenProperties();
        properties.setExpiryDays(EXPIRY_DAYS);
        refreshTokenService = new RefreshTokenService(refreshTokenRepository, properties);
    }

    @Test
    void generateAndPersistStoresOnlySha256HashAndExpiry() {
        User user = user(UserStatus.ACTIVE);
        LocalDateTime before = LocalDateTime.now();

        String rawToken = refreshTokenService.generateAndPersist(user);

        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokenRepository).save(captor.capture());
        RefreshToken saved = captor.getValue();

        assertAll(
                () -> assertTrue(rawToken.length() >= 43, "32 random bytes must be base64url encoded"),
                () -> assertNotEquals(rawToken, saved.getTokenHash()),
                () -> assertEquals(refreshTokenService.hash(rawToken), saved.getTokenHash()),
                () -> assertEquals(64, saved.getTokenHash().length()),
                () -> assertTrue(saved.getTokenHash().matches("[0-9a-f]{64}")),
                () -> assertSame(user, saved.getUser()),
                () -> assertFalse(saved.isRevoked()),
                () -> assertFalse(saved.getExpiresAt().isBefore(before.plusDays(EXPIRY_DAYS))),
                () -> assertFalse(saved.getExpiresAt().isAfter(LocalDateTime.now().plusDays(EXPIRY_DAYS).plusSeconds(5)))
        );
    }

    @Test
    void generatedTokensAreUnique() {
        User user = user(UserStatus.ACTIVE);
        String first = refreshTokenService.generateAndPersist(user);
        String second = refreshTokenService.generateAndPersist(user);

        assertNotEquals(first, second);
        assertNotEquals(refreshTokenService.hash(first), refreshTokenService.hash(second));
    }

    @Test
    void hashIsDeterministicSha256() {
        String token = "sample-refresh-token-value";
        assertEquals(refreshTokenService.hash(token), refreshTokenService.hash(token));
        assertEquals(64, refreshTokenService.hash(token).length());
    }

    @Test
    void validateAndGetUserReturnsUserForValidNonExpiredToken() {
        String rawToken = "valid-raw-refresh-token";
        User user = user(UserStatus.ACTIVE);
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.of(stored(user, LocalDateTime.now().plusDays(3), false)));

        assertSame(user, refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserRejectsUnknownToken() {
        String rawToken = "unknown-refresh-token";
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.empty());

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserRejectsExpiredToken() {
        String rawToken = "expired-refresh-token";
        User user = user(UserStatus.ACTIVE);
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.of(stored(user, LocalDateTime.now().minusSeconds(1), false)));

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserRejectsRevokedToken() {
        String rawToken = "revoked-refresh-token";
        User user = user(UserStatus.ACTIVE);
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.of(stored(user, LocalDateTime.now().plusDays(3), true)));

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserRejectsInactiveUser() {
        String rawToken = "inactive-user-refresh-token";
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.of(stored(user(UserStatus.INACTIVE), LocalDateTime.now().plusDays(3), false)));

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserRejectsBlockedUser() {
        String rawToken = "blocked-user-refresh-token";
        when(refreshTokenRepository.findByTokenHash(refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.of(stored(user(UserStatus.BLOCKED), LocalDateTime.now().plusDays(3), false)));

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(rawToken));
    }

    @Test
    void validateAndGetUserNeverAcceptsJwtAccessToken() {
        String accessToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";

        assertThrows(InvalidRefreshTokenException.class,
                () -> refreshTokenService.validateAndGetUser(accessToken));
    }

    private User user(UserStatus status) {
        User user = new User();
        ReflectionTestUtils.setField(user, "id", 1L);
        user.setName("Utakarsh Jain");
        user.setEmail("utakarsh@example.com");
        user.setRole(Role.USER);
        user.setStatus(status);
        return user;
    }

    private RefreshToken stored(User user, LocalDateTime expiresAt, boolean revoked) {
        RefreshToken token = new RefreshToken();
        token.setUser(user);
        token.setTokenHash("stored-hash");
        token.setExpiresAt(expiresAt);
        token.setRevoked(revoked);
        return token;
    }
}
