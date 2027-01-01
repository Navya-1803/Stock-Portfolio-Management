package com.stockportfolio.identity.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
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
import com.stockportfolio.identity.repository.RefreshTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.JwtService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

import io.jsonwebtoken.Claims;

@SpringBootTest
@RecordApplicationEvents
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(RbacTestController.class)
class RbacIntegrationTest {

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
    private JwtService jwtService;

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
    void registrationDefaultsToUserRoleAndIgnoresClientSuppliedRole() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"RBAC Test","email":"%s","password":"StrongPassword@123","role":"ADMIN"}
                                """.formatted(email)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("USER"));

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        AuthTokens tokens = login(email);

        Claims claims = jwtService.parseAccessToken(tokens.accessToken());

        assertEquals("USER", claims.get("role", String.class));

        mockMvc.perform(get("/api/test/role/user")
                        .header("Authorization", "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));

        mockMvc.perform(get("/api/test/role/admin")
                        .header("Authorization", "Bearer " + tokens.accessToken()))
                .andExpect(status().isForbidden());
    }

    @Test
    void userCanAccessUserAuthorizedResources() throws Exception {
        AuthTokens tokens = registerAndLogin();

        mockMvc.perform(get("/api/test/role/user")
                        .header("Authorization", "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));

        mockMvc.perform(get("/api/user/ping")
                        .header("Authorization", "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));
    }

    @Test
    void adminCanAccessAdminAndUserAuthorizedResources() throws Exception {
        AuthTokens userTokens = registerAndLogin();

        promoteToAdmin(userTokens.userId());

        AuthTokens adminTokens = login(userTokens.email());

        Claims claims = jwtService.parseAccessToken(adminTokens.accessToken());

        assertEquals("ADMIN", claims.get("role", String.class));

        for (String uri : new String[]{
                "/api/test/role/admin",
                "/api/admin/ping",
                "/api/test/role/user",
                "/api/user/ping"
        }) {
            mockMvc.perform(get(uri)
                            .header("Authorization", "Bearer " + adminTokens.accessToken()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("ADMIN"))
                    .andExpect(jsonPath("$.authorities[0]").value("ROLE_ADMIN"));
        }
    }

    @Test
    void userCannotAccessAdminOnlyResourcesWith403() throws Exception {
        AuthTokens tokens = registerAndLogin();

        for (String uri : new String[]{
                "/api/test/role/admin",
                "/api/admin/ping"
        }) {
            mockMvc.perform(get(uri)
                            .header("Authorization", "Bearer " + tokens.accessToken()))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.status").value(403))
                    .andExpect(jsonPath("$.error").value("Forbidden"))
                    .andExpect(jsonPath("$.message").value("Access denied"))
                    .andExpect(jsonPath("$.path").value(uri));
        }
    }

    @Test
    void unauthenticatedRequestsToProtectedResourcesReturn401() throws Exception {
        for (String uri : new String[]{
                "/api/test/role/user",
                "/api/test/role/admin",
                "/api/user/ping",
                "/api/admin/ping",
                "/api/auth/logout"
        }) {
            mockMvc.perform(get(uri))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.status").value(401));
        }
    }

    @Test
    void publicEndpointsRemainAccessibleWithoutAccessToken() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"RBAC Test","email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("USER"));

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
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String refreshToken = JsonPath.read(
                loginResult.getResponse().getContentAsString(),
                "$.refreshToken"
        );

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty());
    }

    @Test
    void logoutStillRequiresAuthentication() throws Exception {
        AuthTokens tokens = registerAndLogin();

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(tokens.refreshToken())))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + tokens.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(tokens.refreshToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"));
    }

    @Test
    void jwtRoleClaimMapsToSpringSecurityAuthorities() throws Exception {
        AuthTokens userTokens = registerAndLogin();

        promoteToAdmin(userTokens.userId());

        AuthTokens adminTokens = login(userTokens.email());

        assertEquals(
                "USER",
                jwtService.parseAccessToken(userTokens.accessToken())
                        .get("role", String.class)
        );

        assertEquals(
                "ADMIN",
                jwtService.parseAccessToken(adminTokens.accessToken())
                        .get("role", String.class)
        );

        // DB is authoritative for role/status: an existing token now reflects current DB role.

        MvcResult promotedResult = mockMvc.perform(get("/api/admin/ping")
                        .header("Authorization", "Bearer " + userTokens.accessToken()))
                .andExpect(status().isOk())
                .andReturn();

        MvcResult adminResult = mockMvc.perform(get("/api/admin/ping")
                        .header("Authorization", "Bearer " + adminTokens.accessToken()))
                .andExpect(status().isOk())
                .andReturn();

        assertEquals(
                List.of("ROLE_ADMIN"),
                JsonPath.read(
                        promotedResult.getResponse().getContentAsString(),
                        "$.authorities"
                )
        );

        assertEquals(
                List.of("ROLE_ADMIN"),
                JsonPath.read(
                        adminResult.getResponse().getContentAsString(),
                        "$.authorities"
                )
        );
    }

    private void promoteToAdmin(Long userId) {
        User user = userRepository.findById(userId).orElseThrow();

        user.setRole(Role.ADMIN);

        userRepository.saveAndFlush(user);
    }

    private AuthTokens registerAndLogin() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"RBAC Test","email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        return login(email);
    }

    private AuthTokens login(String email) throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"StrongPassword@123"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn();

        String body = loginResult.getResponse().getContentAsString();

        Long userId = ((Number) JsonPath.read(body, "$.user.id")).longValue();

        if (!createdUserIds.contains(userId)) {
            createdUserIds.add(userId);
        }

        return new AuthTokens(
                userId,
                email,
                JsonPath.read(body, "$.accessToken"),
                JsonPath.read(body, "$.refreshToken")
        );
    }

    private String uniqueEmail() {
        return "rbac-int-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 10)
                + "@example.com";
    }

    private record AuthTokens(
            Long userId,
            String email,
            String accessToken,
            String refreshToken) {
    }
}