package com.stockportfolio.identity.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import com.jayway.jsonpath.JsonPath;
import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.repository.RefreshTokenRepository;
import com.stockportfolio.identity.service.JwtService;
import com.stockportfolio.identity.service.RefreshTokenService;
import com.stockportfolio.identity.support.AccountVerificationTestSupport;

import jakarta.servlet.Filter;

@SpringBootTest
@RecordApplicationEvents
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
@Import(JwtSecurityIntegrationTest.ProtectedTestController.class)
class JwtSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationEvents applicationEvents;

    @Autowired
    private FilterChainProxy filterChainProxy;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Test
    void registrationAndLoginRemainPubliclyAccessible() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(email)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.password").doesNotExist());

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email, "StrongPassword@123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"));
    }

    @Test
    void protectedEndpointRejectsUnauthenticatedRequestWith401() throws Exception {
        mockMvc.perform(get("/api/test/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.message").value("Authentication required"))
                .andExpect(jsonPath("$.path").value("/api/test/me"));
    }

    @Test
    void protectedEndpointAcceptsValidJwt() throws Exception {
        String token = registerAndLogin();

        MvcResult result = mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").isNumber())
                .andExpect(jsonPath("$.email").isNotEmpty())
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"))
                .andReturn();

        assertNull(
                result.getRequest().getSession(false),
                "Session must not be created for stateless JWT requests"
        );
    }

    @Test
    void expiredJwtIsRejected() throws Exception {
        String expiredToken = jwtService(jwtSecret, -10)
                .generateAccessToken(testUser());

        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void invalidSignatureJwtIsRejected() throws Exception {
        String foreignToken = jwtService(
                "different-signing-key-at-least-32-bytes-long",
                900
        ).generateAccessToken(testUser());

        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer " + foreignToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void malformedJwtIsRejected() throws Exception {
        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongAuthorizationSchemeIsRejected() throws Exception {
        String token = registerAndLogin();

        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Basic " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshEndpointIsPublicAndRenewsAccessTokenUsingHashedRefreshToken() throws Exception {
        String email = uniqueEmail();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(email)))
                .andExpect(status().isCreated());

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email, "StrongPassword@123")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String loginBody = loginResult.getResponse().getContentAsString();
        String refreshToken = JsonPath.read(loginBody, "$.refreshToken");

        assertEquals(
                1,
                refreshTokenRepository.findAll().stream()
                        .filter(stored -> stored.getTokenHash()
                                .equals(refreshTokenService.hash(refreshToken)))
                        .count()
        );

        assertNotEquals(
                refreshToken,
                refreshTokenService.hash(refreshToken)
        );

        MvcResult refreshResult = mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(jsonPath("$.tokenHash").doesNotExist())
                .andReturn();

        String responseBody = refreshResult.getResponse().getContentAsString();

        String renewedAccessToken = JsonPath.read(responseBody, "$.accessToken");
        String rotatedRefreshToken = JsonPath.read(responseBody, "$.refreshToken");

        assertNotEquals(refreshToken, rotatedRefreshToken);

        mockMvc.perform(get("/api/test/me")
                        .header("Authorization", "Bearer " + renewedAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email));
    }

    @Test
    void accessTokenIsNotAcceptedAsRefreshToken() throws Exception {
        String accessToken = registerAndLogin();

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(accessToken)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));
    }

    @Test
    void revokedRefreshTokenIsRejected() throws Exception {
        String refreshToken = loginAndGetRefreshToken(uniqueEmail());

        com.stockportfolio.identity.entity.RefreshToken stored =
                refreshTokenRepository.findByTokenHash(
                        refreshTokenService.hash(refreshToken)
                ).orElseThrow();

        stored.setRevoked(true);

        refreshTokenRepository.saveAndFlush(stored);

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));
    }

    @Test
    void jwtFilterIsRegisteredBeforeAuthorizationFilter() {
        List<Filter> filters = filterChainProxy.getFilters("/api/test/me");

        assertNotNull(filters);

        int jwtIndex = -1;
        int authorizationIndex = -1;

        for (int i = 0; i < filters.size(); i++) {

            if (filters.get(i) instanceof JwtAuthenticationFilter) {
                jwtIndex = i;
            }

            if (filters.get(i) instanceof AuthorizationFilter) {
                authorizationIndex = i;
            }
        }

        assertTrue(jwtIndex >= 0, "JwtAuthenticationFilter must be in the chain");

        assertTrue(
                authorizationIndex >= 0,
                "AuthorizationFilter must be in the chain"
        );

        assertTrue(
                jwtIndex < authorizationIndex,
                "JwtAuthenticationFilter must run before AuthorizationFilter"
        );
    }

    private String registerAndLogin() throws Exception {
        return JsonPath.read(
                loginAndGetResponseBody(uniqueEmail()),
                "$.accessToken"
        );
    }

    private String loginAndGetRefreshToken(String email) throws Exception {
        return JsonPath.read(
                loginAndGetResponseBody(email),
                "$.refreshToken"
        );
    }

    private String loginAndGetResponseBody(String email) throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerJson(email)))
                .andExpect(status().isCreated());

        AccountVerificationTestSupport.verifyEmail(
                mockMvc,
                applicationEvents,
                email
        );

        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginJson(email, "StrongPassword@123")))
                .andExpect(status().isOk())
                .andReturn();

        return result.getResponse().getContentAsString();
    }

    private JwtService jwtService(String secret, long expirySeconds) {
        JwtProperties properties = new JwtProperties();

        properties.setSecret(secret);
        properties.setAccessTokenExpirySeconds(expirySeconds);

        return new JwtService(properties);
    }

    private User testUser() {
        User user = new User();

        ReflectionTestUtils.setField(user, "id", 1L);

        user.setEmail("utakarsh@example.com");
        user.setRole(Role.USER);

        return user;
    }

    private String uniqueEmail() {
        return "jwt-int-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 12)
                + "@example.com";
    }

    private String registerJson(String email) {
        return """
                {"name":"JWT Integration","email":"%s","password":"StrongPassword@123"}
                """.formatted(email);
    }

    private String loginJson(String email, String password) {
        return """
                {"email":"%s","password":"%s"}
                """.formatted(email, password);
    }

    @TestConfiguration
    @org.springframework.web.bind.annotation.RestController
    static class ProtectedTestController {

        @org.springframework.web.bind.annotation.GetMapping("/api/test/me")
        public Map<String, Object> me(Authentication authentication) {
            AuthenticatedUser principal =
                    (AuthenticatedUser) authentication.getPrincipal();

            return Map.of(
                    "id", principal.id(),
                    "email", principal.email(),
                    "role", principal.role().name(),
                    "authorities", authentication.getAuthorities().stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );
        }
    }
}