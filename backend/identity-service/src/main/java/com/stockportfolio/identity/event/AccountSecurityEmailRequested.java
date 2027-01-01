package com.stockportfolio.identity.event;

import com.stockportfolio.identity.enums.TokenPurpose;

public record AccountSecurityEmailRequested(

        Long userId,

        String email,

        String rawToken,

        TokenPurpose purpose

) {

    // Prevent sensitive token values from appearing in logs
    @Override
    public String toString() {

        return "AccountSecurityEmailRequested[purpose=" + purpose + "]";
    }
}