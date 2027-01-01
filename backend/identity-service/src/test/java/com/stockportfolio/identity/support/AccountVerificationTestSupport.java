package com.stockportfolio.identity.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.springframework.http.MediaType;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;

import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;

public final class AccountVerificationTestSupport {

    private AccountVerificationTestSupport() {
    }

    // Capture the verification token from recorded application events
    public static String latestVerificationToken(
            ApplicationEvents events,
            String email) {

        return events.stream(AccountSecurityEmailRequested.class)
                .filter(event -> email.equals(event.email()))
                .filter(event -> event.purpose() == TokenPurpose.EMAIL_VERIFICATION)
                .reduce((first, second) -> second)
                .orElseThrow()
                .rawToken();
    }

    // Verify the registered user's email before testing login
    public static void verifyEmail(
            MockMvc mockMvc,
            ApplicationEvents events,
            String email) throws Exception {

        String rawToken = latestVerificationToken(events, email);

        mockMvc.perform(post("/api/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"%s"}
                                """.formatted(rawToken)))
                .andExpect(status().isOk());
    }
}