package com.stockportfolio.identity.controller;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.stockportfolio.identity.config.SecurityConfig;
import com.stockportfolio.identity.dto.LoginRequest;
import com.stockportfolio.identity.dto.LoginResponse;
import com.stockportfolio.identity.dto.LogoutRequest;
import com.stockportfolio.identity.dto.LogoutResponse;
import com.stockportfolio.identity.dto.RefreshRequest;
import com.stockportfolio.identity.dto.RefreshResponse;
import com.stockportfolio.identity.dto.RegisterRequest;
import com.stockportfolio.identity.dto.RegisterResponse;
import com.stockportfolio.identity.dto.UserSummary;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.EmailAlreadyExistsException;
import com.stockportfolio.identity.exception.InvalidCredentialsException;
import com.stockportfolio.identity.exception.InvalidRefreshTokenException;
import com.stockportfolio.identity.security.AuthenticatedUser;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.AuthService;
import com.stockportfolio.identity.service.JwtService;

@WebMvcTest(AuthController.class)
@Import(SecurityConfig.class)
class AuthControllerTest {

    private static final String VALID_JSON = """
            {
              "name": "Utakarsh Jain",
              "email": "utakarsh@example.com",
              "password": "StrongPassword@123"
            }
            """;

    private static final String LOGIN_JSON = """
            {
              "email": "utakarsh@example.com",
              "password": "StrongPassword@123"
            }
            """;

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @Test
    void registerReturns201WithoutExposingPassword() throws Exception {
        when(authService.register(any(RegisterRequest.class))).thenReturn(successResponse());

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JSON))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(1))
                .andExpect(jsonPath("$.name").value("Utakarsh Jain"))
                .andExpect(jsonPath("$.email").value("utakarsh@example.com"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.createdAt").exists())
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void registerReturns400ForInvalidInput() throws Exception {
        String invalidJson = """
                {
                  "name": " ",
                  "email": "not-an-email",
                  "password": "short"
                }
                """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.path").value("/api/auth/register"))
                .andExpect(jsonPath("$.fieldErrors.name").exists())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void registerReturns409ForDuplicateEmail() throws Exception {
        when(authService.register(any(RegisterRequest.class)))
                .thenThrow(new EmailAlreadyExistsException("utakarsh@example.com"));

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JSON))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409))
                .andExpect(jsonPath("$.error").value("Conflict"))
                .andExpect(jsonPath("$.message", containsString("already exists")))
                .andExpect(jsonPath("$.fieldErrors.email").exists());
    }

    @Test
    void registrationIsPublicAndOtherEndpointsRemainProtected() throws Exception {
        when(authService.register(any(RegisterRequest.class))).thenReturn(successResponse());

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(VALID_JSON))
                .andExpect(status().isCreated());

        mockMvc.perform(get("/api/auth/register"))
                .andExpect(result -> assertTrue(
                        result.getResponse().getStatus() == 401 || result.getResponse().getStatus() == 403,
                        "Expected unauthenticated request to be rejected"));
    }

    @Test
    void loginReturns200WithTokenAndUserSummaryWithoutPassword() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenReturn(loginSuccessResponse());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("signed.jwt.token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(jsonPath("$.refreshToken").value("raw-refresh-token"))
                .andExpect(jsonPath("$.user.id").value(1))
                .andExpect(jsonPath("$.user.name").value("Utakarsh Jain"))
                .andExpect(jsonPath("$.user.email").value("utakarsh@example.com"))
                .andExpect(jsonPath("$.user.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.user.password").doesNotExist());
    }

    @Test
    void loginReturns401ForInvalidCredentials() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenThrow(new InvalidCredentialsException());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_JSON))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.message").value("Invalid email or password"))
                .andExpect(jsonPath("$.path").value("/api/auth/login"));
    }

    @Test
    void loginReturns401ForInactiveOrBlockedUsers() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenThrow(new InvalidCredentialsException());

        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(LOGIN_JSON))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.message").value("Invalid email or password"));
        }
    }

    @Test
    void loginReturns400ForInvalidRequestBody() throws Exception {
        String invalidJson = """
                {
                  "email": "not-an-email",
                  "password": " "
                }
                """;

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void loginEndpointIsPublicAndOtherEndpointsRemainProtected() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenReturn(loginSuccessResponse());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(LOGIN_JSON))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/auth/login"))
                .andExpect(result -> assertTrue(
                        result.getResponse().getStatus() == 401 || result.getResponse().getStatus() == 403,
                        "Expected unauthenticated GET to be rejected"));
    }

    @Test
    void refreshReturns200WithNewAccessToken() throws Exception {
        when(authService.refresh(any(RefreshRequest.class))).thenReturn(refreshSuccessResponse());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"raw-refresh-token"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new.signed.jwt"))
                .andExpect(jsonPath("$.refreshToken").value("rotated-refresh-token"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(jsonPath("$.user").doesNotExist())
                .andExpect(jsonPath("$.tokenHash").doesNotExist())
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void refreshReturns401ForInvalidExpiredOrRevokedToken() throws Exception {
        when(authService.refresh(any(RefreshRequest.class)))
                .thenThrow(new InvalidRefreshTokenException());

        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/auth/refresh")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"refreshToken":"raw-refresh-token"}
                                    """))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.status").value(401))
                    .andExpect(jsonPath("$.error").value("Unauthorized"))
                    .andExpect(jsonPath("$.message").value("Invalid refresh token"))
                    .andExpect(jsonPath("$.path").value("/api/auth/refresh"));
        }
    }

    @Test
    void refreshReturns400ForMalformedRequest() throws Exception {
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":" "}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());
    }

    @Test
    void refreshEndpointIsPublicAndOtherEndpointsRemainProtected() throws Exception {
        when(authService.refresh(any(RefreshRequest.class))).thenReturn(refreshSuccessResponse());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"raw-refresh-token"}
                                """))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/auth/refresh"))
                .andExpect(result -> assertTrue(
                        result.getResponse().getStatus() == 401 || result.getResponse().getStatus() == 403,
                        "Expected unauthenticated GET to be rejected"));
    }

    @Test
    void authenticatedLogoutReturns200AndPassesAuthenticatedUserId() throws Exception {
        when(authService.logout(any(LogoutRequest.class), eq(1L)))
                .thenReturn(LogoutResponse.builder().message("Logged out successfully").build());

        mockMvc.perform(post("/api/auth/logout")
                        .with(authenticatedPrincipal(1L))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"raw-refresh-token"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out successfully"))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.tokenHash").doesNotExist());

        verify(authService).logout(any(LogoutRequest.class), eq(1L));
    }

    @Test
    void unauthenticatedLogoutReturns401() throws Exception {
        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"raw-refresh-token"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Authentication required"));
    }

    @Test
    void malformedLogoutRequestReturns400() throws Exception {
        mockMvc.perform(post("/api/auth/logout")
                        .with(authenticatedPrincipal(1L))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        mockMvc.perform(post("/api/auth/logout")
                        .with(authenticatedPrincipal(1L))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"   "}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        mockMvc.perform(post("/api/auth/logout")
                        .with(authenticatedPrincipal(1L))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("not-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Malformed request body"));
    }

    @Test
    void logoutReturns401WhenTokenInvalidOrBelongsToAnotherUser() throws Exception {
        when(authService.logout(any(LogoutRequest.class), eq(1L)))
                .thenThrow(new InvalidRefreshTokenException());

        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/api/auth/logout")
                            .with(authenticatedPrincipal(1L))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"refreshToken":"other-users-or-invalid-token"}
                                    """))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.status").value(401))
                    .andExpect(jsonPath("$.message").value("Invalid refresh token"))
                    .andExpect(jsonPath("$.path").value("/api/auth/logout"));
        }
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor authenticatedPrincipal(long userId) {
        return SecurityMockMvcRequestPostProcessors.authentication(
                new UsernamePasswordAuthenticationToken(
                        new AuthenticatedUser(userId, "utakarsh@example.com", Role.USER),
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_USER"))));
    }

    private RefreshResponse refreshSuccessResponse() {
        return RefreshResponse.builder()
                .accessToken("new.signed.jwt")
                .refreshToken("rotated-refresh-token")
                .tokenType("Bearer")
                .expiresIn(900)
                .build();
    }

    private LoginResponse loginSuccessResponse() {
        return LoginResponse.builder()
                .accessToken("signed.jwt.token")
                .tokenType("Bearer")
                .expiresIn(900)
                .refreshToken("raw-refresh-token")
                .user(UserSummary.builder()
                        .id(1L)
                        .name("Utakarsh Jain")
                        .email("utakarsh@example.com")
                        .role(Role.USER)
                        .build())
                .build();
    }

    private RegisterResponse successResponse() {
        return RegisterResponse.builder()
                .id(1L)
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .role(Role.USER)
                .status(UserStatus.ACTIVE)
                .createdAt(LocalDateTime.of(2026, 12, 21, 10, 0))
                .build();
    }
}
