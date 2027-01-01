package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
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

    private User activeUser;

    @BeforeEach
    void setUp() {

        RefreshTokenProperties properties =
                new RefreshTokenProperties();

        properties.setExpiryDays(EXPIRY_DAYS);

        refreshTokenService = new RefreshTokenService(
                refreshTokenRepository,
                properties
        );

        activeUser = user(UserStatus.ACTIVE);
    }

    @Test
    void generateAndPersistStoresOnlySha256HashAndExpiry() {

        LocalDateTime before = LocalDateTime.now();

        String rawToken =
                refreshTokenService.generateAndPersist(activeUser);

        ArgumentCaptor<RefreshToken> captor =
                ArgumentCaptor.forClass(RefreshToken.class);

        verify(refreshTokenRepository).save(captor.capture());

        RefreshToken saved = captor.getValue();

        assertAll(
                () -> assertTrue(
                        rawToken.length() >= 43,
                        "32 random bytes must be base64url encoded"),

                () -> assertNotEquals(rawToken, saved.getTokenHash()),

                () -> assertEquals(
                        refreshTokenService.hash(rawToken),
                        saved.getTokenHash()),

                () -> assertEquals(64, saved.getTokenHash().length()),

                () -> assertTrue(
                        saved.getTokenHash().matches("[0-9a-f]{64}")),

                () -> assertSame(activeUser, saved.getUser()),

                () -> assertFalse(saved.isRevoked()),

                () -> assertFalse(saved.getExpiresAt()
                        .isBefore(before.plusDays(EXPIRY_DAYS))),

                () -> assertFalse(saved.getExpiresAt()
                        .isAfter(LocalDateTime.now()
                                .plusDays(EXPIRY_DAYS)
                                .plusSeconds(5)))
        );
    }

    @Test
    void generatedTokensAreUnique() {

        assertNotEquals(
                refreshTokenService.generateAndPersist(activeUser),
                refreshTokenService.generateAndPersist(activeUser)
        );
    }

    @Test
    void hashIsDeterministicSha256() {

        String token = "sample-refresh-token-value";

        assertEquals(
                refreshTokenService.hash(token),
                refreshTokenService.hash(token)
        );

        assertEquals(64, refreshTokenService.hash(token).length());
    }

    @Test
    void rotateRevokesOldTokenAndReturnsNewRawTokenStoredOnlyAsHash() {

        LocalDateTime before = LocalDateTime.now();

        String oldRawToken = "valid-old-refresh-token";

        String oldHash = refreshTokenService.hash(oldRawToken);

        RefreshToken oldRecord = stored(
                activeUser,
                oldHash,
                LocalDateTime.now().plusDays(3),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(oldHash))
                .thenReturn(Optional.of(oldRecord));

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotate(oldRawToken);

        ArgumentCaptor<RefreshToken> captor =
                ArgumentCaptor.forClass(RefreshToken.class);

        verify(refreshTokenRepository).saveAndFlush(captor.capture());

        RefreshToken newRecord = captor.getValue();

        assertAll(
                () -> assertTrue(
                        oldRecord.isRevoked(),
                        "Old token must be revoked"),

                () -> assertSame(activeUser, result.user()),

                () -> assertNotEquals(
                        oldRawToken, result.rawRefreshToken()),

                () -> assertNotEquals(
                        result.rawRefreshToken(), newRecord.getTokenHash()),

                () -> assertEquals(
                        refreshTokenService.hash(result.rawRefreshToken()),
                        newRecord.getTokenHash()),

                () -> assertNotEquals(
                        oldHash, newRecord.getTokenHash()),

                () -> assertTrue(
                        newRecord.getTokenHash().matches("[0-9a-f]{64}")),

                () -> assertSame(activeUser, newRecord.getUser()),

                () -> assertFalse(newRecord.isRevoked()),

                () -> assertFalse(newRecord.getExpiresAt()
                        .isBefore(before.plusDays(EXPIRY_DAYS))),

                () -> assertFalse(newRecord.getExpiresAt()
                        .isAfter(LocalDateTime.now()
                                .plusDays(EXPIRY_DAYS)
                                .plusSeconds(5)))
        );
    }

    @Test
    void rotateUsesPessimisticWriteLockLookup() {

        String oldRawToken = "lock-checked-refresh-token";

        String oldHash = refreshTokenService.hash(oldRawToken);

        when(refreshTokenRepository.findByTokenHashForUpdate(oldHash))
                .thenReturn(Optional.of(
                        stored(
                                activeUser,
                                oldHash,
                                LocalDateTime.now().plusDays(3),
                                false
                        )
                ));

        refreshTokenService.rotate(oldRawToken);

        verify(refreshTokenRepository)
                .findByTokenHashForUpdate(oldHash);
    }

    @Test
    void rotateRejectsUnknownTokenWithoutWriting() {

        String rawToken = "unknown-refresh-token";

        when(refreshTokenRepository.findByTokenHashForUpdate(
                refreshTokenService.hash(rawToken)))
                .thenReturn(Optional.empty());

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(rawToken)
        );

        verify(refreshTokenRepository, never()).saveAndFlush(any());
    }

    @Test
    void rotateRejectsExpiredTokenWithoutRevokingOrWriting() {

        String rawToken = "expired-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        RefreshToken record = stored(
                activeUser,
                hash,
                LocalDateTime.now().minusSeconds(1),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(record));

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(rawToken)
        );

        assertAll(
                () -> assertFalse(record.isRevoked()),
                () -> verify(refreshTokenRepository, never())
                        .saveAndFlush(any())
        );
    }

    @Test
    void rotateRejectsRevokedTokenWithoutWriting() {

        String rawToken = "revoked-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(
                        stored(
                                activeUser,
                                hash,
                                LocalDateTime.now().plusDays(3),
                                true
                        )
                ));

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(rawToken)
        );

        verify(refreshTokenRepository, never()).saveAndFlush(any());
    }

    @Test
    void rotateRejectsInactiveUser() {

        assertRotationRejectedForStatus(UserStatus.INACTIVE);
    }

    @Test
    void rotateRejectsBlockedUser() {

        assertRotationRejectedForStatus(UserStatus.BLOCKED);
    }

    @Test
    void rotateNeverAcceptsJwtAccessToken() {

        String accessToken =
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(accessToken)
        );

        verify(refreshTokenRepository, never())
                .findByTokenHashForUpdate(any());
    }

    @Test
    void rotateRejectsBlankToken() {

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate("   ")
        );

        verify(refreshTokenRepository, never())
                .findByTokenHashForUpdate(any());
    }

    @Test
    void revokeMarksOwnTokenAsRevokedUsingPessimisticLock() {

        String rawToken = "own-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        RefreshToken record = stored(
                activeUser,
                hash,
                LocalDateTime.now().plusDays(3),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(record));

        refreshTokenService.revoke(rawToken, 1L);

        assertAll(
                () -> assertTrue(record.isRevoked()),

                () -> verify(refreshTokenRepository)
                        .findByTokenHashForUpdate(hash),

                () -> verify(refreshTokenRepository, never())
                        .saveAndFlush(any())
        );
    }

    @Test
    void revokeIsIdempotentForAlreadyRevokedOwnToken() {

        String rawToken = "already-revoked-own-token";

        String hash = refreshTokenService.hash(rawToken);

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(
                        stored(
                                activeUser,
                                hash,
                                LocalDateTime.now().plusDays(3),
                                true
                        )
                ));

        refreshTokenService.revoke(rawToken, 1L);

        verify(refreshTokenRepository)
                .findByTokenHashForUpdate(hash);
    }

    @Test
    void revokeHandlesExpiredOwnTokenSafely() {

        String rawToken = "expired-own-token";

        String hash = refreshTokenService.hash(rawToken);

        RefreshToken record = stored(
                activeUser,
                hash,
                LocalDateTime.now().minusSeconds(10),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(record));

        refreshTokenService.revoke(rawToken, 1L);

        assertTrue(record.isRevoked());
    }

    @Test
    void revokeRejectsAnotherUsersTokenWithoutRevokingIt() {

        String rawToken = "other-users-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        User otherUser = user(UserStatus.ACTIVE);

        ReflectionTestUtils.setField(otherUser, "id", 2L);

        RefreshToken record = stored(
                otherUser,
                hash,
                LocalDateTime.now().plusDays(3),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(record));

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.revoke(rawToken, 1L)
        );

        assertFalse(record.isRevoked());
    }

    @Test
    void revokeRejectsUnknownInvalidAndBlankTokens() {

        String unknownToken = "unknown-refresh-token";

        when(refreshTokenRepository.findByTokenHashForUpdate(
                refreshTokenService.hash(unknownToken)))
                .thenReturn(Optional.empty());

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.revoke(unknownToken, 1L)
        );

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.revoke(
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
                        1L
                )
        );

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.revoke("  ", 1L)
        );

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.revoke(unknownToken, null)
        );
    }

    @Test
    void rotateRejectsUnverifiedUser() {

        activeUser.setEmailVerified(false);

        String rawToken = "unverified-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        RefreshToken oldRecord = stored(
                activeUser,
                hash,
                LocalDateTime.now().plusDays(3),
                false
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(oldRecord));

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(rawToken)
        );

        assertFalse(oldRecord.isRevoked());

        verify(refreshTokenRepository, never()).saveAndFlush(any());
    }

    @Test
    void revokeAllForUserDelegatesToRepository() {

        refreshTokenService.revokeAllForUser(1L);

        verify(refreshTokenRepository).revokeAllByUserId(1L);
    }

    private void assertRotationRejectedForStatus(UserStatus status) {

        String rawToken =
                status.name().toLowerCase() + "-user-refresh-token";

        String hash = refreshTokenService.hash(rawToken);

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(
                        stored(
                                user(status),
                                hash,
                                LocalDateTime.now().plusDays(3),
                                false
                        )
                ));

        assertThrows(
                InvalidRefreshTokenException.class,
                () -> refreshTokenService.rotate(rawToken)
        );

        verify(refreshTokenRepository, never()).saveAndFlush(any());
    }

    private User user(UserStatus status) {

        User user = new User();

        ReflectionTestUtils.setField(user, "id", 1L);

        user.setName("Utakarsh Jain");
        user.setEmail("utakarsh@example.com");
        user.setRole(Role.USER);
        user.setStatus(status);
        user.setEmailVerified(true);

        return user;
    }

    private RefreshToken stored(
            User user,
            String tokenHash,
            LocalDateTime expiresAt,
            boolean revoked) {

        RefreshToken token = new RefreshToken();

        token.setUser(user);
        token.setTokenHash(tokenHash);
        token.setExpiresAt(expiresAt);
        token.setRevoked(revoked);

        return token;
    }
}