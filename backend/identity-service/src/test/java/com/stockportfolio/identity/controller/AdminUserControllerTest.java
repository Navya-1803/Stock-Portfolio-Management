package com.stockportfolio.identity.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import com.stockportfolio.identity.dto.UserStatusResponse;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.UserNotFoundException;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.security.AuthenticatedUser;
import com.stockportfolio.identity.service.JwtService;
import com.stockportfolio.identity.service.UserAccountService;

@WebMvcTest(AdminUserController.class)
@Import(SecurityConfig.class)
class AdminUserControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private UserAccountService userAccountService;

    @MockitoBean
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @Test
    void adminCanUpdateUserStatus() throws Exception {
        when(userAccountService.updateStatus(5L, UserStatus.BLOCKED))
                .thenReturn(UserStatusResponse.builder().id(5L).status(UserStatus.BLOCKED).build());

        mockMvc.perform(patch("/api/admin/users/5/status")
                        .with(admin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(5))
                .andExpect(jsonPath("$.status").value("BLOCKED"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.email").doesNotExist());
    }

    @Test
    void userGets403() throws Exception {
        mockMvc.perform(patch("/api/admin/users/5/status")
                        .with(user())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.message").value("Access denied"));
    }

    @Test
    void unauthenticatedGets401() throws Exception {
        mockMvc.perform(patch("/api/admin/users/5/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"BLOCKED"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void missingUserReturns404() throws Exception {
        when(userAccountService.updateStatus(eq(99L), any(UserStatus.class)))
                .thenThrow(new UserNotFoundException(99L));

        mockMvc.perform(patch("/api/admin/users/99/status")
                        .with(admin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"INACTIVE"}
                                """))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.message").value("User not found"));
    }

    @Test
    void invalidStatusReturns400() throws Exception {
        mockMvc.perform(patch("/api/admin/users/5/status")
                        .with(admin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"DISABLED"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.message").value("Invalid status value"));
    }

    @Test
    void missingStatusReturns400() throws Exception {
        mockMvc.perform(patch("/api/admin/users/5/status")
                        .with(admin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.status").exists());
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor admin() {
        return SecurityMockMvcRequestPostProcessors.authentication(
                new UsernamePasswordAuthenticationToken(
                        new AuthenticatedUser(1L, "admin@example.com", Role.ADMIN),
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor user() {
        return SecurityMockMvcRequestPostProcessors.authentication(
                new UsernamePasswordAuthenticationToken(
                        new AuthenticatedUser(2L, "user@example.com", Role.USER),
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_USER"))));
    }
}
