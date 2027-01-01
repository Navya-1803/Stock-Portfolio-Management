package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@RecordApplicationEvents
@Transactional
class EmailVerificationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private UserRepository userRepository;

    // Test that unverified users cannot log in

    @Test
    void registrationRequiresEmailVerificationBeforeLogin() throws Exception {

        String email = register();

        assertFalse(
                userRepository.findByEmail(email)
                        .orElseThrow()
                        .isEmailVerified()
        );

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message")
                        .value("Please verify your email address before logging in"))
                .andExpect(jsonPath("$.accessToken").doesNotExist())
                .andExpect(jsonPath("$.refreshToken").doesNotExist());
    }

    // Test successful verification, login and token reuse prevention

    @Test
    void verificationAllowsLoginAndConsumesToken() throws Exception {

        String email = register();

        String token = AccountVerificationTestSupport
                .latestVerificationToken(applicationEvents, email);

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        assertTrue(
                userRepository.findByEmail(email)
                        .orElseThrow()
                        .isEmailVerified()
        );

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());

        mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"%s"}
                                """.formatted(token)))
                .andExpect(status().isBadRequest());
    }

    // Test invalid verification token

    @Test
    void verificationRejectsInvalidToken() throws Exception {

        mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"invalid-token"}
                                """))
                .andExpect(status().isBadRequest());
    }

    private String register() throws Exception {

        String email = "be03-verify-"
                + UUID.randomUUID()
                + "@example.com";

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                    "name":"Verification Test",
                                    "email":"%s",
                                    "password":"StrongPassword@123"
                                }
                                """.formatted(email)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.emailVerified").value(false));

        return email;
    }

    private String loginJson(String email) {

        return """
                {
                    "email":"%s",
                    "password":"StrongPassword@123"
                }
                """.formatted(email);
    }
}