package com.stockportfolio.identity.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import jakarta.validation.constraints.Min;
import lombok.Getter;
import lombok.Setter;

@Component
@Validated
@ConfigurationProperties(prefix = "account.security.token")
@Getter
@Setter
public class AccountSecurityTokenProperties {

    @Min(1)
    private long passwordResetExpiryMinutes = 15;

    @Min(1)
    private long emailVerificationExpiryMinutes = 1440;
}