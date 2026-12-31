package com.stockportfolio.user.controller;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.time.LocalDateTime;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.stockportfolio.user.config.SecurityConfig;
import com.stockportfolio.user.dto.response.UserProfileResponse;
import com.stockportfolio.user.enums.AccountStatus;
import com.stockportfolio.user.exception.GlobalExceptionHandler;
import com.stockportfolio.user.exception.ProfileNotFoundException;
import com.stockportfolio.user.security.AuthenticatedUser;
import com.stockportfolio.user.service.UserProfileService;

@WebMvcTest(value = UserProfileController.class, properties = "jwt.secret=ThisIsAValidTestSecretKeyOfAtLeast32Bytes!")
@Import({SecurityConfig.class, GlobalExceptionHandler.class})
class UserProfileControllerTest {
    @Autowired MockMvc mockMvc;
    @MockitoBean UserProfileService service;

    @Test void authenticatedUserCanCreateProfile() throws Exception {
        when(service.create(any(), any())).thenReturn(response());
        mockMvc.perform(post("/api/users/me").with(user()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Navya Raj\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.userId").value(7))
                .andExpect(jsonPath("$.fullName").value("Navya Raj"));
    }

    @Test void authenticatedUserCanGetOwnProfile() throws Exception {
        when(service.getMyProfile(7L)).thenReturn(response());
        mockMvc.perform(get("/api/users/me").with(user()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.email").value("navya@example.com"));
    }

    @Test void authenticatedUserCanPatchPreferences() throws Exception {
        when(service.updateMyProfile(eq(7L), any())).thenReturn(response());
        mockMvc.perform(patch("/api/users/me").with(user()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"theme\":\"DARK\",\"emailNotifications\":false}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.userId").value(7));
    }

    @Test void unauthenticatedRequestIsRejected() throws Exception {
        mockMvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized());
    }

    @Test void missingProfileReturns404() throws Exception {
        when(service.getMyProfile(7L)).thenThrow(new ProfileNotFoundException(7L));
        mockMvc.perform(get("/api/users/me").with(user()))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.status").value(404));
    }

    @Test void invalidCreateBodyReturns400() throws Exception {
        mockMvc.perform(post("/api/users/me").with(user()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\" \"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.fieldErrors.fullName").exists());
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor user() {
        AuthenticatedUser principal = new AuthenticatedUser(7L, "navya@example.com", "USER");
        var auth = new UsernamePasswordAuthenticationToken(principal, null,
                List.of(new SimpleGrantedAuthority("ROLE_USER")));
        return authentication(auth);
    }

    private UserProfileResponse response() {
        LocalDateTime now = LocalDateTime.now();
        return new UserProfileResponse(7L, "navya@example.com", "Navya Raj", false, AccountStatus.ACTIVE,
                "Asia/Kolkata", "INR", "dd-MM-yyyy", "INTERNATIONAL", "SYSTEM", true, true, false, now, now);
    }
}
