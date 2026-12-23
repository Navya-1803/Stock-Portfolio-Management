package com.stockportfolio.identity.config;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDateTime;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.stockportfolio.identity.controller.AuthController;
import com.stockportfolio.identity.dto.LoginRequest;
import com.stockportfolio.identity.dto.LoginResponse;
import com.stockportfolio.identity.dto.RefreshRequest;
import com.stockportfolio.identity.dto.RefreshResponse;
import com.stockportfolio.identity.dto.RegisterRequest;
import com.stockportfolio.identity.dto.RegisterResponse;
import com.stockportfolio.identity.dto.UserSummary;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.AuthService;
import com.stockportfolio.identity.service.JwtService;

@WebMvcTest(AuthController.class)
@Import(SecurityConfig.class)
class SecurityConfigTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @Test
    void passwordEncoderBeanIsBcrypt() {
        String hash = passwordEncoder.encode("StrongPassword@123");
        assertAll(
                () -> assertTrue(passwordEncoder instanceof BCryptPasswordEncoder),
                () -> assertNotEquals("StrongPassword@123", hash),
                () -> assertTrue(hash.startsWith("$2")),
                () -> assertTrue(passwordEncoder.matches("StrongPassword@123", hash))
        );
    }

    @Test
    void loginAndRegistrationArePubliclyAccessible() throws Exception {
        when(authService.login(any(LoginRequest.class))).thenReturn(LoginResponse.builder()
                .accessToken("signed.jwt.token")
                .tokenType("Bearer")
                .expiresIn(900)
                .user(UserSummary.builder().id(1L).name("Utakarsh Jain")
                        .email("utakarsh@example.com").role(Role.USER).build())
                .build());
        when(authService.register(any(RegisterRequest.class))).thenReturn(RegisterResponse.builder()
                .id(1L)
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .role(Role.USER)
                .status(UserStatus.ACTIVE)
                .createdAt(LocalDateTime.of(2026, 12, 22, 10, 0))
                .build());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"utakarsh@example.com","password":"StrongPassword@123"}
                                """))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Utakarsh Jain","email":"utakarsh@example.com","password":"StrongPassword@123"}
                                """))
                .andExpect(status().isCreated());
    }

    @Test
    void refreshIsPubliclyAccessibleAndOtherEndpointsRemainProtectedByDefault() throws Exception {
        when(authService.refresh(any(RefreshRequest.class))).thenReturn(RefreshResponse.builder()
                .accessToken("new.signed.jwt.token")
                .refreshToken("rotated-refresh-token")
                .tokenType("Bearer")
                .expiresIn(900)
                .build());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"raw-refresh-token"}
                                """))
                .andExpect(status().isOk());

        for (String uri : new String[] {"/api/auth/login", "/api/auth/register", "/api/auth/refresh",
                "/api/auth/logout", "/api/portfolios"}) {
            int status = mockMvc.perform(get(uri)).andReturn().getResponse().getStatus();
            assertTrue(status == 401 || status == 403,
                    "Expected unauthenticated GET " + uri + " to be rejected, got " + status);
        }
    }
}
