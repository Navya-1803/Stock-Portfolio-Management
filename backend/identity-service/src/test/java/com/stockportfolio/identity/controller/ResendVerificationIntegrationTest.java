package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;
import java.util.UUID;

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
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

import jakarta.persistence.EntityManager;

@SpringBootTest(properties = "account-security.mail.enabled=false")
@AutoConfigureMockMvc
@ActiveProfiles("test")
@RecordApplicationEvents
@Transactional
class ResendVerificationIntegrationTest {

    private static final String RESPONSE_MESSAGE =
            "If an eligible account exists, a verification email will be sent.";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private EntityManager entityManager;

    // Test resend verification for an unknown email address

    @Test
    void unknownEmailReturnsGenericResponse() throws Exception {

        String email = uniqueEmail();

        resendVerification(email);

        assertEquals(
                0L,
                countVerificationEvents(email)
        );
    }

    // Test that immediate resend requests are prevented

    @Test
    void preventsImmediateResendRequests() throws Exception {

        String email = register();

        long eventsBefore = countVerificationEvents(email);

        resendVerification(email);

        assertEquals(
                eventsBefore,
                countVerificationEvents(email)
        );
    }

    // Test successful token generation after the cooldown period

    @Test
    void generatesNewVerificationTokenAfterCooldown() throws Exception {

        String email = register();

        String oldToken =
                AccountVerificationTestSupport.latestVerificationToken(
                        applicationEvents,
                        email
                );

        moveTokensOutsideCooldown(email);

        resendVerification(email);

        String newToken =
                AccountVerificationTestSupport.latestVerificationToken(
                        applicationEvents,
                        email
                );

        assertNotEquals(oldToken, newToken);

        assertEquals(
                2L,
                countVerificationEvents(email)
        );

        // Confirm the previous verification token was revoked

        entityManager.flush();

        Long userId = userRepository.findByEmail(email)
                .orElseThrow()
                .getId();

        Long revokedCount = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM account_security_tokens
                WHERE user_id = ?
                  AND purpose = 'EMAIL_VERIFICATION'
                  AND revoked_at IS NOT NULL
                """,
                Long.class,
                userId
        );

        assertEquals(
                Long.valueOf(1),
                revokedCount
        );

        // Verify the account using the newly generated token

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );
    }

    // Test that verified accounts cannot request another token

    @Test
    void verifiedAccountDoesNotReceiveAnotherToken() throws Exception {

        String email = register();

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        moveTokensOutsideCooldown(email);

        long eventsBefore = countVerificationEvents(email);

        resendVerification(email);

        assertEquals(
                eventsBefore,
                countVerificationEvents(email)
        );
    }

    // Test resend verification for a blocked account

    @Test
    void blockedAccountDoesNotReceiveVerificationToken() throws Exception {

        String email = register();

        User user = userRepository.findByEmail(email)
                .orElseThrow();

        user.setStatus(UserStatus.BLOCKED);

        userRepository.saveAndFlush(user);

        moveTokensOutsideCooldown(email);

        long eventsBefore = countVerificationEvents(email);

        resendVerification(email);

        assertEquals(
                eventsBefore,
                countVerificationEvents(email)
        );
    }

    // Test the maximum number of tokens generated per hour

    @Test
    void preventsRequestsAboveHourlyLimit() throws Exception {

        String email = register();

        // Registration has already generated the first token

        for (int i = 0; i < 4; i++) {

            moveTokensOutsideCooldown(email);

            resendVerification(email);
        }

        assertEquals(
                5L,
                countVerificationEvents(email)
        );

        moveTokensOutsideCooldown(email);

        // The sixth request must not generate another verification token

        resendVerification(email);

        assertEquals(
                5L,
                countVerificationEvents(email)
        );
    }

    // Test invalid email format

    @Test
    void rejectsInvalidEmailFormat() throws Exception {

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "email":"invalid-email"
                                }
                                """))
                .andExpect(status().isBadRequest());
    }

    // Test missing email field

    @Test
    void rejectsMissingEmail() throws Exception {

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    // Register a new test user

    private String register() throws Exception {

        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "name":"Resend Verification Test",
                                    "email":"%s",
                                    "password":"StrongPassword@123"
                                }
                                """.formatted(email)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.emailVerified").value(false));

        return email;
    }

    // Submit a resend verification request

    private void resendVerification(String email) throws Exception {

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "email":"%s"
                                }
                                """.formatted(email)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.message").value(RESPONSE_MESSAGE))
                .andExpect(jsonPath("$.token").doesNotExist());
    }

    // Count verification email events for the specified user

    private long countVerificationEvents(String email) {

        return applicationEvents
                .stream(AccountSecurityEmailRequested.class)
                .filter(event -> email.equals(event.email()))
                .filter(event ->
                        event.purpose() == TokenPurpose.EMAIL_VERIFICATION)
                .count();
    }

    // Simulate elapsed time without waiting for the cooldown period

    private void moveTokensOutsideCooldown(String email) {

        Long userId = userRepository.findByEmail(email)
                .orElseThrow()
                .getId();

        entityManager.flush();

        jdbcTemplate.update(
                """
                UPDATE account_security_tokens
                SET created_at = ?
                WHERE user_id = ?
                  AND purpose = 'EMAIL_VERIFICATION'
                """,
                LocalDateTime.now().minusMinutes(2),
                userId
        );

        entityManager.clear();
    }

    // Generate a unique email address for each test

    private String uniqueEmail() {

        return "be03-resend-"
                + UUID.randomUUID()
                + "@example.com";
    }
}