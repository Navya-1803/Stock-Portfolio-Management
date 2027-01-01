package com.stockportfolio.identity.event;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.core.task.SyncTaskExecutor;

import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

import com.stockportfolio.identity.enums.TokenPurpose;

@ExtendWith(MockitoExtension.class)
class AccountSecurityEmailListenerTest {

    private static final String EMAIL =
            "test@example.com";

    private static final String FROM =
            "sender@example.com";

    private static final String RAW_TOKEN =
            "A".repeat(43);

    @Mock
    private JavaMailSender mailSender;

    private AccountSecurityEmailListener emailListener;

    @BeforeEach
    void setUp() {

        emailListener = new AccountSecurityEmailListener(
                mailSender,
                new SyncTaskExecutor(),
                FROM
        );
    }

    // Test successful email verification message delivery

    @Test
    void sendsEmailVerificationMessage() {

        AccountSecurityEmailRequested event =
                new AccountSecurityEmailRequested(
                        1L,
                        EMAIL,
                        RAW_TOKEN,
                        TokenPurpose.EMAIL_VERIFICATION
                );

        emailListener.handleEmailRequested(event);

        ArgumentCaptor<SimpleMailMessage> captor =
                ArgumentCaptor.forClass(SimpleMailMessage.class);

        verify(mailSender).send(captor.capture());

        SimpleMailMessage message = captor.getValue();

        assertEquals(FROM, message.getFrom());

        assertArrayEquals(
                new String[]{EMAIL},
                message.getTo()
        );

        assertEquals(
                "Stock Portfolio Management - Verify Your Email",
                message.getSubject()
        );

        assertTrue(
                message.getText().contains(RAW_TOKEN)
        );

        assertTrue(
                message.getText().contains("/api/auth/verify-email")
        );

        assertTrue(
                message.getText().contains("24 hours")
        );
    }

    // Test successful password reset message delivery

    @Test
    void sendsPasswordResetMessage() {

        AccountSecurityEmailRequested event =
                new AccountSecurityEmailRequested(
                        1L,
                        EMAIL,
                        RAW_TOKEN,
                        TokenPurpose.PASSWORD_RESET
                );

        emailListener.handleEmailRequested(event);

        ArgumentCaptor<SimpleMailMessage> captor =
                ArgumentCaptor.forClass(SimpleMailMessage.class);

        verify(mailSender).send(captor.capture());

        SimpleMailMessage message = captor.getValue();

        assertEquals(FROM, message.getFrom());

        assertArrayEquals(
                new String[]{EMAIL},
                message.getTo()
        );

        assertEquals(
                "Stock Portfolio Management - Password Reset",
                message.getSubject()
        );

        assertTrue(
                message.getText().contains(RAW_TOKEN)
        );

        assertTrue(
                message.getText().contains("/api/auth/reset-password")
        );

        assertTrue(
                message.getText().contains("15 minutes")
        );
    }

    // Test SMTP delivery failure handling

    @Test
    void handlesMailDeliveryFailure() {

        AccountSecurityEmailRequested event =
                new AccountSecurityEmailRequested(
                        1L,
                        EMAIL,
                        RAW_TOKEN,
                        TokenPurpose.EMAIL_VERIFICATION
                );

        doThrow(new MailSendException("Simulated SMTP failure"))
                .when(mailSender)
                .send(any(SimpleMailMessage.class));

        assertDoesNotThrow(
                () -> emailListener.handleEmailRequested(event)
        );

        verify(mailSender).send(
                any(SimpleMailMessage.class)
        );
    }

    // Test that verification emails contain the configured frontend link
    @Test
    void verificationEmailContainsFrontendLink() {

        org.springframework.test.util.ReflectionTestUtils.setField(
                emailListener,
                "verificationUrl",
                "https://example.com/verify-email"
        );

        AccountSecurityEmailRequested event =
                new AccountSecurityEmailRequested(
                        1L,
                        EMAIL,
                        RAW_TOKEN,
                        TokenPurpose.EMAIL_VERIFICATION
                );

        emailListener.handleEmailRequested(event);

        ArgumentCaptor<SimpleMailMessage> captor =
                ArgumentCaptor.forClass(SimpleMailMessage.class);

        verify(mailSender).send(captor.capture());

        SimpleMailMessage message = captor.getValue();

        assertTrue(
                message.getText().contains(
                        "https://example.com/verify-email?token=" + RAW_TOKEN
                )
        );
    }
}