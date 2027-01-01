package com.stockportfolio.identity.event;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;

import org.springframework.core.task.TaskExecutor;
import org.springframework.core.task.TaskRejectedException;

import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.util.UriComponentsBuilder;

import com.stockportfolio.identity.enums.TokenPurpose;

@Component
@ConditionalOnProperty(
        prefix = "account-security.mail",
        name = "enabled",
        havingValue = "true"
)
public class AccountSecurityEmailListener {

    private static final Logger log =
            LoggerFactory.getLogger(AccountSecurityEmailListener.class);

    private final JavaMailSender mailSender;

    private final TaskExecutor mailExecutor;

    private final String fromAddress;

    @Value("${account-security.mail.verify-url:}")
    private String verificationUrl = "";

    @Value("${account-security.mail.reset-url:}")
    private String passwordResetUrl = "";

    public AccountSecurityEmailListener(
        JavaMailSender mailSender,
        @Qualifier("accountSecurityMailExecutor")
        TaskExecutor mailExecutor,
        @Value("${account-security.mail.from}")
        String fromAddress) {

      this.mailSender = mailSender;

      this.mailExecutor = mailExecutor;

      this.fromAddress = fromAddress;
    }

    // Handle account security email events after successful transaction commit

    @TransactionalEventListener(
            phase = TransactionPhase.AFTER_COMMIT
    )
    public void handleEmailRequested(
            AccountSecurityEmailRequested event) {

        try {

            mailExecutor.execute(() -> sendEmail(event));

        } catch (TaskRejectedException exception) {

            // Never expose raw security tokens in application logs

            log.warn(
                    "Account security email queue is full. Purpose: {}",
                    event.purpose()
            );
        }
    }

    // Send an email based on the purpose of the security token

    private void sendEmail(AccountSecurityEmailRequested event) {

        SimpleMailMessage message = new SimpleMailMessage();

        message.setFrom(fromAddress);

        message.setTo(event.email());

        // Construct the email verification message

        if (event.purpose() == TokenPurpose.EMAIL_VERIFICATION) {

            message.setSubject(
                    "Stock Portfolio Management - Verify Your Email"
            );

            message.setText(
                    buildVerificationEmail(event.rawToken())
            );

        }

        // Construct the password reset message

        else if (event.purpose() == TokenPurpose.PASSWORD_RESET) {

            message.setSubject(
                    "Stock Portfolio Management - Password Reset"
            );

            message.setText(
                    buildPasswordResetEmail(event.rawToken())
            );

        }

        // Handle unsupported token purposes

        else {

            log.warn(
                    "Unsupported account security email purpose: {}",
                    event.purpose()
            );

            return;
        }

        // Deliver the email through the configured Gmail SMTP server

        try {

            mailSender.send(message);

            log.info(
                    "Account security email sent successfully. Purpose: {}",
                    event.purpose()
            );

        } catch (MailException exception) {

            // Handle SMTP failures without exposing sensitive information

            log.error(
                    "Account security email delivery failed. Purpose: {}, Error type: {}",
                    event.purpose(),
                    exception.getClass().getSimpleName()
            );
        }
    }

    // Build the account verification email

    private String buildVerificationEmail(String token) {

    String verificationLink =
            buildSecurityLink(verificationUrl, token);

    String linkInstructions = verificationLink.isBlank()
            ? ""
            : "Verify your email using this link:\n"
                + verificationLink + "\n\n";

    return """
            Hello,

            Thank you for registering with Stock Portfolio Management.

            %sVerification token:

            %s

            Alternatively, submit the token to:

            POST /api/auth/verify-email

            This token is valid for 24 hours and can be used only once.

            If you did not register for this account, please ignore this email.

            Regards,
            Stock Portfolio Management Team
            """.formatted(linkInstructions, token);
    }

    // Build the password reset email

    private String buildPasswordResetEmail(String token) {

    String resetLink =
            buildSecurityLink(passwordResetUrl, token);

    String linkInstructions = resetLink.isBlank()
            ? ""
            : "Reset your password using this link:\n"
                + resetLink + "\n\n";

    return """
            Hello,

            We received a request to reset your Stock Portfolio Management password.

            %sPassword reset token:

            %s

            Alternatively, submit this token with your new password to:

            POST /api/auth/reset-password

            This token is valid for 15 minutes and can be used only once.

            If you did not request a password reset, please ignore this email.

            Regards,
            Stock Portfolio Management Team
            """.formatted(linkInstructions, token);
    }

    // Construct an account security link using a configured frontend URL

    private String buildSecurityLink(
            String frontendUrl,
            String token) {

        if (frontendUrl == null || frontendUrl.isBlank()) {

            return "";
        }

        return UriComponentsBuilder
                .fromUriString(frontendUrl)
                .queryParam("token", token)
                .build()
                .toUriString();
    }
}