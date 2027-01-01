package com.stockportfolio.identity.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.jayway.jsonpath.JsonPath;
import com.stockportfolio.identity.entity.RefreshToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.RefreshTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.RefreshTokenService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

@SpringBootTest
@RecordApplicationEvents
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(com.stockportfolio.identity.security.RbacTestController.class)
class AccountStatusIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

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
    void adminCanUpdateStatusAndUserCannot() throws Exception {
        LoginResult target = registerAndLogin(uniqueEmail("status-user"));
        LoginResult user = registerAndLogin(uniqueEmail("status-user"));
        LoginResult admin = registerAndLogin(uniqueEmail("status-admin"));

        promoteToAdmin(admin.userId());

        LoginResult adminLogin = login(admin.email());

        mockMvc.perform(patch("/api/admin/users/" + target.userId() + "/status")
                        .header("Authorization", "Bearer " + user.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/admin/users/" + target.userId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(patch("/api/admin/users/" + target.userId() + "/status")
                        .header("Authorization", "Bearer " + adminLogin.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(target.userId()))
                .andExpect(jsonPath("$.status").value("BLOCKED"));

        User updated = userRepository.findById(target.userId()).orElseThrow();

        assertEquals(UserStatus.BLOCKED, updated.getStatus());
        assertEquals(Role.USER, updated.getRole());
        assertEquals(target.email(), updated.getEmail());
    }

    @Test
    void inactiveAndBlockedUsersCannotLoginAndNoRefreshTokenIsCreated() throws Exception {
        String inactiveEmail = uniqueEmail("inactive");

        register(inactiveEmail);

        User inactive = userRepository.findByEmail(inactiveEmail).orElseThrow();

        createdUserIds.add(inactive.getId());
        inactive.setStatus(UserStatus.INACTIVE);
        userRepository.saveAndFlush(inactive);

        long before = countTokensFor(inactive.getId());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(inactiveEmail)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid email or password"));

        assertEquals(before, countTokensFor(inactive.getId()));

        String blockedEmail = uniqueEmail("blocked");

        register(blockedEmail);

        User blocked = userRepository.findByEmail(blockedEmail).orElseThrow();

        createdUserIds.add(blocked.getId());
        blocked.setStatus(UserStatus.BLOCKED);
        userRepository.saveAndFlush(blocked);

        before = countTokensFor(blocked.getId());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(blockedEmail)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid email or password"));

        assertEquals(before, countTokensFor(blocked.getId()));
    }

    @Test
    void statusChangeBlocksExistingJwtAndRefresh() throws Exception {
        LoginResult target = registerAndLogin(uniqueEmail("status-live"));
        LoginResult admin = registerAndLogin(uniqueEmail("status-admin"));

        promoteToAdmin(admin.userId());

        LoginResult adminLogin = login(admin.email());

        mockMvc.perform(get("/api/test/role/user")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isOk());

        mockMvc.perform(patch("/api/admin/users/" + target.userId() + "/status")
                        .header("Authorization", "Bearer " + adminLogin.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"INACTIVE"}
                                """))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/test/role/user")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(target.refreshToken())))
                .andExpect(status().isUnauthorized());

        assertFalse(
                refreshTokenRepository
                        .findByTokenHash(refreshTokenService.hash(target.refreshToken()))
                        .orElseThrow()
                        .isRevoked(),
                "Rejected refresh must not create a new active token by revoking semantics unexpectedly except existing behavior"
        );
    }

    @Test
    void invalidStatusAndMissingUserReturnProperErrors() throws Exception {
        LoginResult admin = registerAndLogin(uniqueEmail("status-admin"));

        promoteToAdmin(admin.userId());

        LoginResult adminLogin = login(admin.email());

        mockMvc.perform(patch("/api/admin/users/999999/status")
                        .header("Authorization", "Bearer " + adminLogin.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"ACTIVE"}
                                """))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("User not found"));

        mockMvc.perform(patch("/api/admin/users/" + admin.userId() + "/status")
                        .header("Authorization", "Bearer " + adminLogin.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"NOPE"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Invalid status value"));
    }

    @Test
    void roleChangesAreReflectedFromDatabaseForExistingJwt() throws Exception {
        LoginResult target = registerAndLogin(uniqueEmail("role-live"));

        mockMvc.perform(get("/api/admin/ping")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isForbidden());

        promoteToAdmin(target.userId());

        mockMvc.perform(get("/api/admin/ping")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_ADMIN"));

        User user = userRepository.findById(target.userId()).orElseThrow();

        user.setRole(Role.USER);
        userRepository.saveAndFlush(user);

        mockMvc.perform(get("/api/admin/ping")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/user/ping")
                        .header("Authorization", "Bearer " + target.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"));
    }

    private long countTokensFor(Long userId) {
        return refreshTokenRepository.findAll().stream()
                .filter(t -> t.getUser().getId().equals(userId))
                .count();
    }

    private void promoteToAdmin(Long userId) {
        User user = userRepository.findById(userId).orElseThrow();

        user.setRole(Role.ADMIN);
        userRepository.saveAndFlush(user);
    }

    private void register(String email) throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Status User","email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );
    }

    private LoginResult registerAndLogin(String email) throws Exception {
        register(email);
        return login(email);
    }

    private LoginResult login(String email) throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email)))
                .andExpect(status().isOk())
                .andReturn();

        String body = loginResult.getResponse().getContentAsString();

        Long userId = ((Number) JsonPath.read(body, "$.user.id")).longValue();

        if (!createdUserIds.contains(userId)) {
            createdUserIds.add(userId);
        }

        return new LoginResult(
                userId,
                email,
                JsonPath.read(body, "$.accessToken"),
                JsonPath.read(body, "$.refreshToken")
        );
    }

    private String loginJson(String email) {
        return """
                {"email":"%s","password":"StrongPassword@123"}
                """.formatted(email);
    }

    private String uniqueEmail(String prefix) {
        return prefix + "-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 10)
                + "@example.com";
    }

    private record LoginResult(
            Long userId,
            String email,
            String accessToken,
            String refreshToken) {
    }
}