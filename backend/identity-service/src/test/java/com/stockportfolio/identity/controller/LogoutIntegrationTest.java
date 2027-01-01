package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.jayway.jsonpath.JsonPath;
import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.repository.RefreshTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.security.AuthenticatedUser;
import com.stockportfolio.identity.service.RefreshTokenService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

@SpringBootTest
@RecordApplicationEvents
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(LogoutIntegrationTest.LogoutTestController.class)
class LogoutIntegrationTest {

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
    void loginLogoutThenRefreshIsRejectedAndLogoutIsIdempotent() throws Exception {
        LoginResult login = registerAndLogin();

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(login.refreshToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.tokenHash").doesNotExist());

        RefreshToken stored = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(login.refreshToken()))
                .orElseThrow();

        assertTrue(stored.isRevoked());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(login.refreshToken())))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(login.refreshToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"));
    }

    @Test
    void unauthenticatedLogoutReturns401AndMalformedRequestsReturn400() throws Exception {
        LoginResult login = registerAndLogin();

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(login.refreshToken())))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Authentication required"));

        assertFalse(refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(login.refreshToken()))
                .orElseThrow()
                .isRevoked());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("not-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Malformed request body"));
    }

    @Test
    void userCannotRevokeAnotherUsersRefreshToken() throws Exception {
        LoginResult first = registerAndLogin();
        LoginResult second = registerAndLogin();

        assertNotEquals(first.userId(), second.userId());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + first.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(second.refreshToken())))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));

        RefreshToken secondToken = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(second.refreshToken()))
                .orElseThrow();

        assertFalse(
                secondToken.isRevoked(),
                "Another user's token must remain active"
        );

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(second.refreshToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void invalidUnknownExpiredAndAccessTokenLogoutAreHandledSafely() throws Exception {
        LoginResult login = registerAndLogin();

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"}
                                """))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson("unknown-refresh-token")))
                .andExpect(status().isUnauthorized());

        RefreshToken stored = refreshTokenRepository
                .findByTokenHash(refreshTokenService.hash(login.refreshToken()))
                .orElseThrow();

        stored.setExpiresAt(LocalDateTime.now().minusSeconds(10));

        refreshTokenRepository.saveAndFlush(stored);

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(login.refreshToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"));

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(login.refreshToken())))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutDoesNotInvalidateAlreadyIssuedStatelessAccessToken() throws Exception {
        LoginResult login = registerAndLogin();

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(logoutJson(login.refreshToken())))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer " + login.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(login.email()))
                .andExpect(jsonPath("$.id").value(login.userId()));
    }

    private String logoutJson(String refreshToken) {
        return """
                {"refreshToken":"%s"}
                """.formatted(refreshToken);
    }

    private LoginResult registerAndLogin() throws Exception {

        String email = "logout-int-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 12)
                + "@example.com";

        MvcResult registerResult = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Logout Test","email":"%s","password":"StrongPassword@123"}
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

    @TestConfiguration
    @org.springframework.web.bind.annotation.RestController
    static class LogoutTestController {

        @org.springframework.web.bind.annotation.GetMapping("/api/test/me")
        public Map<String, Object> me(Authentication authentication) {
            AuthenticatedUser principal =
                    (AuthenticatedUser) authentication.getPrincipal();

            return Map.of(
                    "id", principal.id(),
                    "email", principal.email()
            );
        }
    }
}