package com.stockportfolio.identity.repository;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;

import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;

import jakarta.persistence.LockModeType;

@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class RefreshTokenRepositoryTest {

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private UserRepository userRepository;

    @Test
    void persistHashFindByHashAndVerifyUserAssociation() {
        User user = userRepository.save(user());
        String rawToken = "raw-" + UUID.randomUUID();
        String tokenHash = sha256Hex(rawToken);

        RefreshToken saved = refreshTokenRepository.saveAndFlush(refreshToken(user, tokenHash));

        Optional<RefreshToken> found = refreshTokenRepository.findByTokenHash(tokenHash);
        assertTrue(found.isPresent());
        RefreshToken loaded = found.get();
        assertAll(
                () -> assertNotNull(saved.getId()),
                () -> assertEquals(tokenHash, loaded.getTokenHash()),
                () -> assertFalse(rawToken.equals(loaded.getTokenHash())),
                () -> assertEquals(user.getId(), loaded.getUser().getId()),
                () -> assertEquals(user.getEmail(), loaded.getUser().getEmail()),
                () -> assertFalse(loaded.isRevoked()),
                () -> assertNotNull(loaded.getCreatedAt()),
                () -> assertTrue(loaded.getExpiresAt().isAfter(LocalDateTime.now()))
        );
    }

    @Test
    void findByUnknownHashReturnsEmpty() {
        assertTrue(refreshTokenRepository.findByTokenHash("missing-hash").isEmpty());
        assertTrue(refreshTokenRepository.findByTokenHashForUpdate("missing-hash").isEmpty());
    }

    @Test
    void findByTokenHashForUpdateUsesPessimisticWriteLockAndReflectsRevocation() throws Exception {
        Method method = RefreshTokenRepository.class.getMethod("findByTokenHashForUpdate", String.class);
        LockModeType lockMode = method.getAnnotation(org.springframework.data.jpa.repository.Lock.class).value();
        assertEquals(LockModeType.PESSIMISTIC_WRITE, lockMode);

        User user = userRepository.save(user());
        String oldHash = sha256Hex("old-" + UUID.randomUUID());
        String newHash = sha256Hex("new-" + UUID.randomUUID());
        RefreshToken oldToken = refreshTokenRepository.saveAndFlush(refreshToken(user, oldHash));
        RefreshToken newToken = refreshTokenRepository.saveAndFlush(refreshToken(user, newHash));

        RefreshToken locked = refreshTokenRepository.findByTokenHashForUpdate(oldHash).orElseThrow();
        locked.setRevoked(true);
        refreshTokenRepository.flush();

        assertAll(
                () -> assertEquals(oldToken.getId(), locked.getId()),
                () -> assertTrue(refreshTokenRepository.findByTokenHashForUpdate(oldHash).orElseThrow().isRevoked()),
                () -> assertFalse(refreshTokenRepository.findByTokenHashForUpdate(newHash).orElseThrow().isRevoked()),
                () -> assertEquals(user.getId(), newToken.getUser().getId())
        );
    }

    private String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private User user() {
        User user = new User();
        user.setName("Utakarsh Jain");
        user.setEmail("refresh-repo-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12) + "@example.com");
        user.setPassword("encoded-password");
        user.setRole(Role.USER);
        user.setStatus(UserStatus.ACTIVE);
        return user;
    }

    private RefreshToken refreshToken(User user, String tokenHash) {
        RefreshToken token = new RefreshToken();
        token.setUser(user);
        token.setTokenHash(tokenHash);
        token.setExpiresAt(LocalDateTime.now().plusDays(7));
        token.setRevoked(false);
        return token;
    }
}
