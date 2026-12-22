package com.stockportfolio.identity.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "refresh.token")
public class RefreshTokenProperties {

    private long expiryDays = 7;

    public long getExpiryDays() {
        return expiryDays;
    }

    public void setExpiryDays(long expiryDays) {
        this.expiryDays = expiryDays;
    }
}
