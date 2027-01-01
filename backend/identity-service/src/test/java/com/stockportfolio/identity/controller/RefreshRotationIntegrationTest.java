package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.jayway.jsonpath.JsonPath;
import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.repository.RefreshTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.JwtService;
import com.stockportfolio.identity.service.RefreshTokenService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

import io.jsonwebtoken.Claims;

@SpringBootTest
@RecordApplicationEvents
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RefreshRotationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private JwtService jwtService;

    @Value("${jwt.access-token-expiry-seconds}")
    private long accessTokenExpirySeconds;

    @Value("${refresh.token.expiry-days}")
    private long refreshExpiryDays;

    private final List<Long> createdUserIds = new ArrayList<>();

    @AfterEach
    void cleanUp() {
        if (!createdUserIds.isEmpty()) {
            List<RefreshToken> tokens = refreshTokenRepository.findAll().stream()
                    .filter(token -> createdUserIds.contains(token.getUser().getId()))
                    .toList();

            refreshTokenRepository.deleteAll(tokens);

            for (Long userId : createdUserIds) {
                jdbcTemplate.update(
                        "DELETE FROM account_security_tokens WHERE user_id = ?",
                        userId
                );
            }

            userRepository.deleteAllById(createdUserIds);
            createdUserIds.clear();
        }
    }

    @Test
    void successfulRotationRevokesOldTokenAndNewTokenWorksForNextRotation() throws Exception {
        LoginResult login = registerAndLogin();

        LocalDateTime beforeRotation = LocalDateTime.now();

        MvcResult firstResult = performRefresh(login.refreshToken())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(accessTokenExpirySeconds))
                .andExpect(jsonPath("$.tokenHash").doesNotExist())
                .andExpect(jsonPath("$.user").doesNotExist())
                .andReturn();

        String firstBody = firstResult.getResponse().getContentAsString();

        String newAccessToken = JsonPath.read(firstBody, "$.accessToken");
        String newRefreshToken = JsonPath.read(firstBody, "$.refreshToken");

        assertNotEquals(login.refreshToken(), newRefreshToken);

        Claims claims = jwtService.parseAccessToken(newAccessToken);

        assertEquals(String.valueOf(login.userId()), claims.getSubject());
        assertEquals(login.email(), claims.get("email", String.class));

        RefreshToken oldRecord = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(login.refreshToken()))
                .orElseThrow();

        RefreshToken newRecord = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(newRefreshToken))
                .orElseThrow();

        assertAll(
                () -> assertTrue(oldRecord.isRevoked(), "Old token must be revoked"),
                () -> assertFalse(newRecord.isRevoked()),
                () -> assertNotEquals(login.refreshToken(), newRecord.getTokenHash()),
                () -> assertNotEquals(newRefreshToken, newRecord.getTokenHash()),
                () -> assertEquals(login.userId(), newRecord.getUser().getId()),
                () -> assertFalse(newRecord.getExpiresAt()
                        .isBefore(beforeRotation.plusDays(refreshExpiryDays))),
                () -> assertFalse(newRecord.getExpiresAt()
                        .isAfter(LocalDateTime.now().plusDays(refreshExpiryDays).plusSeconds(5)))
        );

        performRefresh(login.refreshToken())
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));

        MvcResult secondResult = performRefresh(newRefreshToken)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String secondRefreshToken = JsonPath.read(
                secondResult.getResponse().getContentAsString(),
                "$.refreshToken"
        );

        assertNotEquals(newRefreshToken, secondRefreshToken);

        assertTrue(refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(newRefreshToken))
                .orElseThrow()
                .isRevoked());
    }

    @Test
    void expiredRevokedUnknownAndMalformedTokensAreRejected() throws Exception {
        LoginResult login = registerAndLogin();

        long tokenCountBefore = refreshTokenRepository.count();

        RefreshToken expiredRecord = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(login.refreshToken()))
                .orElseThrow();

        expiredRecord.setExpiresAt(LocalDateTime.now().minusSeconds(10));

        refreshTokenRepository.saveAndFlush(expiredRecord);

        performRefresh(login.refreshToken())
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));

        assertFalse(
                refreshTokenRepository.findByTokenHash(expiredRecord.getTokenHash())
                        .orElseThrow().isRevoked(),
                "Failed rotation must not revoke the old token"
        );

        assertEquals(
                tokenCountBefore,
                refreshTokenRepository.count(),
                "Failed rotation must not create a new token record"
        );

        performRefresh("unknown-refresh-token-value")
                .andExpect(status().isUnauthorized());

        performRefresh(login.accessToken())
                .andExpect(status().isUnauthorized());

        String validRefreshToken = login.refreshToken();

        expiredRecord.setExpiresAt(LocalDateTime.now().plusDays(1));
        expiredRecord.setRevoked(true);

        refreshTokenRepository.saveAndFlush(expiredRecord);

        performRefresh(validRefreshToken)
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":" "}
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void concurrentRequestsCannotRotateTheSameOldTokenMoreThanOnce() throws Exception {
        LoginResult login = registerAndLogin();

        int attempts = 6;

        CountDownLatch ready = new CountDownLatch(attempts);
        CountDownLatch start = new CountDownLatch(1);

        ExecutorService executor = Executors.newFixedThreadPool(attempts);

        try {
            List<Future<RefreshAttempt>> futures = new ArrayList<>();

            for (int i = 0; i < attempts; i++) {
                futures.add(executor.submit(() -> {
                    ready.countDown();

                    assertTrue(start.await(10, TimeUnit.SECONDS));

                    MvcResult result = performRefresh(login.refreshToken())
                            .andReturn();

                    return new RefreshAttempt(
                            result.getResponse().getStatus(),
                            result.getResponse().getContentAsString()
                    );
                }));
            }

            assertTrue(ready.await(10, TimeUnit.SECONDS));

            start.countDown();

            int successes = 0;
            int unauthorized = 0;

            String rotatedToken = null;

            for (Future<RefreshAttempt> future : futures) {
                RefreshAttempt attempt = future.get(30, TimeUnit.SECONDS);

                if (attempt.status() == 200) {
                    successes++;
                    rotatedToken = JsonPath.read(attempt.body(), "$.refreshToken");

                } else if (attempt.status() == 401) {
                    unauthorized++;

                } else {
                    throw new AssertionError(
                            "Unexpected status " + attempt.status() + ": " + attempt.body()
                    );
                }
            }

            assertEquals(
                    1,
                    successes,
                    "Exactly one concurrent rotation must succeed"
            );

            assertEquals(attempts - 1, unauthorized);
            assertNotNull(rotatedToken);

            List<RefreshToken> userTokens = refreshTokenRepository.findAll().stream()
                    .filter(token -> token.getUser().getId().equals(login.userId()))
                    .toList();

            assertEquals(
                    2,
                    userTokens.size(),
                    "One revoked old token and one active replacement token"
            );

            assertEquals(
                    1,
                    userTokens.stream().filter(token -> !token.isRevoked()).count()
            );

            assertEquals(
                    refreshTokenService.hash(rotatedToken),
                    userTokens.stream()
                            .filter(token -> !token.isRevoked())
                            .findFirst()
                            .orElseThrow()
                            .getTokenHash()
            );

        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void rotationIsAtomicWhenUserIsNotActive() throws Exception {
        LoginResult login = registerAndLogin();

        long tokenCountBefore = refreshTokenRepository.count();

        com.stockportfolio.identity.entity.User user =
                userRepository.findById(login.userId()).orElseThrow();

        user.setStatus(com.stockportfolio.identity.enums.UserStatus.BLOCKED);

        userRepository.saveAndFlush(user);

        performRefresh(login.refreshToken())
                .andExpect(status().isUnauthorized());

        assertAll(
                () -> assertFalse(refreshTokenRepository.findByTokenHash(
                        refreshTokenService.hash(login.refreshToken()))
                        .orElseThrow().isRevoked()),

                () -> assertEquals(tokenCountBefore, refreshTokenRepository.count())
        );
    }

    private org.springframework.test.web.servlet.ResultActions performRefresh(
            String refreshToken) throws Exception {

        return mockMvc.perform(post("/api/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"refreshToken":"%s"}
                        """.formatted(refreshToken)));
    }

    private LoginResult registerAndLogin() throws Exception {
        String email = "rot-int-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 12)
                + "@example.com";

        MvcResult registerResult = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Rotation Test","email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isCreated())
                .andReturn();

        long userId = ((Number) JsonPath.read(
                registerResult.getResponse().getContentAsString(),
                "$.id"
        )).longValue();

        createdUserIds.add(userId);

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn();

        String loginBody = loginResult.getResponse().getContentAsString();

        return new LoginResult(
                userId,
                email,
                JsonPath.read(loginBody, "$.accessToken"),
                JsonPath.read(loginBody, "$.refreshToken")
        );
    }

    private record LoginResult(
            Long userId,
            String email,
            String accessToken,
            String refreshToken) {
    }

    private record RefreshAttempt(int status, String body) {
    }
}