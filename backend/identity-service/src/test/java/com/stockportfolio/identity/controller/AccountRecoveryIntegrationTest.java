package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.context.annotation.Import;

import com.stockportfolio.identity.security.RbacTestController;
import com.jayway.jsonpath.JsonPath;

import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.AccountSecurityTokenService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

@SpringBootTest(properties = "account-security.mail.enabled=false")
@AutoConfigureMockMvc
@ActiveProfiles("test")
@RecordApplicationEvents
@Import(RbacTestController.class)
class AccountRecoveryIntegrationTest {

    private static final String OLD_PASSWORD =
            "StrongPassword@123";

    private static final String NEW_PASSWORD =
            "NewPassword@123";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AccountSecurityTokenService tokenService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private String email;

    // Remove test data after each integration test

    @AfterEach
    void cleanUp() {

        if (email == null) {

            return;
        }

        userRepository.findByEmail(email)
                .ifPresent(user -> {

                    jdbcTemplate.update(
                            "DELETE FROM account_security_tokens WHERE user_id = ?",
                            user.getId()
                    );

                    jdbcTemplate.update(
                            "DELETE FROM refresh_tokens WHERE user_id = ?",
                            user.getId()
                    );

                    userRepository.deleteById(user.getId());
                });
    }

    // Test complete password reset and existing session invalidation

    @Test
    void passwordResetInvalidatesOldAccessAndRefreshTokens()
            throws Exception {

        registerAndVerify();

        AuthTokens oldTokens = login(OLD_PASSWORD);

        String resetToken = requestPasswordReset();

        mockMvc.perform(get("/api/user/ping")
                        .header(
                                "Authorization",
                                "Bearer " + oldTokens.accessToken()
                        ))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, NEW_PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message")
                        .value("Password has been reset successfully"));

        // Old access token must be rejected

        mockMvc.perform(get("/api/user/ping")
                        .header(
                                "Authorization",
                                "Bearer " + oldTokens.accessToken()
                        ))
                .andExpect(status().isUnauthorized());

        // Old refresh token must be rejected

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "refreshToken":"%s"
                                }
                                """.formatted(oldTokens.refreshToken())))
                .andExpect(status().isUnauthorized());

        // Old password must be rejected

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(OLD_PASSWORD)))
                .andExpect(status().isUnauthorized());

        // User session version must be incremented

        User user = userRepository.findByEmail(email)
                .orElseThrow();

        assertEquals(
                1L,
                user.getSessionVersion()
        );

        // New password must allow login

        AuthTokens newTokens = login(NEW_PASSWORD);

        assertNotEquals(
                oldTokens.accessToken(),
                newTokens.accessToken()
        );

        // New access token must allow protected endpoint access

        mockMvc.perform(get("/api/user/ping")
                        .header(
                                "Authorization",
                                "Bearer " + newTokens.accessToken()
                        ))
                .andExpect(status().isOk());

        // Used reset token must not be accepted again

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, "AnotherPassword@123")))
                .andExpect(status().isBadRequest());
    }

    // Test that verification and reset tokens cannot be interchanged

    @Test
    void rejectsTokensWithIncorrectPurpose() throws Exception {

        register();

        String verificationToken =
                AccountVerificationTestSupport.latestVerificationToken(
                        applicationEvents,
                        email
                );

        // Verification token cannot be used for password reset

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(
                                verificationToken,
                                NEW_PASSWORD
                        )))
                .andExpect(status().isBadRequest());

        // Original verification token must remain usable

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        String resetToken = requestPasswordReset();

        // Password reset token cannot be used for email verification

        mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "token":"%s"
                                }
                                """.formatted(resetToken)))
                .andExpect(status().isBadRequest());

        // Original reset token must remain usable

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, NEW_PASSWORD)))
                .andExpect(status().isOk());
    }

    // Test password reset using an expired token

    @Test
    void expiredPasswordResetTokenIsRejected() throws Exception {

        registerAndVerify();

        String resetToken = requestPasswordReset();

        User user = userRepository.findByEmail(email)
                .orElseThrow();

        // Simulate expiration without waiting for the actual expiry duration

        jdbcTemplate.update(
                """
                UPDATE account_security_tokens
                SET expires_at = ?
                WHERE user_id = ?
                  AND purpose = 'PASSWORD_RESET'
                """,
                LocalDateTime.now().minusMinutes(1),
                user.getId()
        );

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, NEW_PASSWORD)))
                .andExpect(status().isBadRequest());

        // Original password must remain valid

        login(OLD_PASSWORD);

        User unchangedUser = userRepository.findByEmail(email)
                .orElseThrow();

        assertEquals(
                0L,
                unchangedUser.getSessionVersion()
        );
    }

    // Test concurrent consumption of the same password reset token

    @Test
    void concurrentPasswordResetRequestsAllowOnlyOneSuccess()
            throws Exception {

        registerAndVerify();

        String resetToken = requestPasswordReset();

        ExecutorService executor =
                Executors.newFixedThreadPool(2);

        CountDownLatch ready = new CountDownLatch(2);

        CountDownLatch start = new CountDownLatch(1);

        try {

            Future<Integer> firstRequest = executor.submit(() -> {

                ready.countDown();

                if (!start.await(10, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrent test start timed out"
                    );
                }

                return executeReset(resetToken);
            });

            Future<Integer> secondRequest = executor.submit(() -> {

                ready.countDown();

                if (!start.await(10, TimeUnit.SECONDS)) {

                    throw new IllegalStateException(
                            "Concurrent test start timed out"
                    );
                }

                return executeReset(resetToken);
            });

            assertTrue(
                    ready.await(10, TimeUnit.SECONDS)
            );

            start.countDown();

            int firstStatus =
                    firstRequest.get(30, TimeUnit.SECONDS);

            int secondStatus =
                    secondRequest.get(30, TimeUnit.SECONDS);

            boolean correctResult =
                    (firstStatus == 200 && secondStatus == 400)
                            || (firstStatus == 400 && secondStatus == 200);

            assertTrue(
                    correctResult,
                    "Only one password reset request should succeed"
            );

            User user = userRepository.findByEmail(email)
                    .orElseThrow();

            assertEquals(
                    1L,
                    user.getSessionVersion()
            );

        } finally {

            start.countDown();

            executor.shutdownNow();

            executor.awaitTermination(
                    10,
                    TimeUnit.SECONDS
            );
        }
    }

    // Test that reset tokens are stored only as hashes

    @Test
    void passwordResetTokenIsStoredAsHash() throws Exception {

        registerAndVerify();

        String rawToken = requestPasswordReset();

        User user = userRepository.findByEmail(email)
                .orElseThrow();

        String storedHash = jdbcTemplate.queryForObject(
                """
                SELECT token_hash
                FROM account_security_tokens
                WHERE user_id = ?
                  AND purpose = 'PASSWORD_RESET'
                """,
                String.class,
                user.getId()
        );

        assertNotEquals(
                rawToken,
                storedHash
        );

        assertEquals(
                tokenService.hash(rawToken),
                storedHash
        );

        assertEquals(
                64,
                storedHash.length()
        );
    }

    // Test that invalid password requests do not consume valid tokens

    @Test
    void invalidPasswordDoesNotConsumeResetToken()
            throws Exception {

        registerAndVerify();

        String resetToken = requestPasswordReset();

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, "short")))
                .andExpect(status().isBadRequest());

        // The same token must still work with a valid password

        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(resetJson(resetToken, NEW_PASSWORD)))
                .andExpect(status().isOk());
    }

    // Register a unique test user

    private void register() throws Exception {

        email = "be03-recovery-"
                + UUID.randomUUID()
                + "@example.com";

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "name":"Account Recovery Test",
                                    "email":"%s",
                                    "password":"%s"
                                }
                                """.formatted(email, OLD_PASSWORD)))
                .andExpect(status().isCreated());
    }

    // Register and verify the test user

    private void registerAndVerify() throws Exception {

        register();

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );
    }

    // Authenticate the test user

    private AuthTokens login(String password) throws Exception {

        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(password)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String response =
                result.getResponse().getContentAsString();

        return new AuthTokens(
                JsonPath.read(response, "$.accessToken"),
                JsonPath.read(response, "$.refreshToken")
        );
    }

    // Request and capture a password reset token through recorded events

    private String requestPasswordReset() throws Exception {

        mockMvc.perform(post("/api/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "email":"%s"
                                }
                                """.formatted(email)))
                .andExpect(status().isAccepted());

        return applicationEvents
                .stream(AccountSecurityEmailRequested.class)
                .filter(event -> email.equals(event.email()))
                .filter(event ->
                        event.purpose() == TokenPurpose.PASSWORD_RESET)
                .reduce((first, second) -> second)
                .orElseThrow()
                .rawToken();
    }

    // Execute reset and return the HTTP status

    private int executeReset(String token) throws Exception {

        MvcResult result = mockMvc.perform(
                        post("/api/auth/reset-password")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(resetJson(token, NEW_PASSWORD)))
                .andReturn();

        return result.getResponse().getStatus();
    }

    // Construct the login request

    private String loginJson(String password) {

        return """
                {
                    "email":"%s",
                    "password":"%s"
                }
                """.formatted(email, password);
    }

    // Construct the password reset request

    private String resetJson(
            String token,
            String newPassword) {

        return """
                {
                    "token":"%s",
                    "newPassword":"%s"
                }
                """.formatted(token, newPassword);
    }

    private record AuthTokens(
            String accessToken,
            String refreshToken) {
    }
}