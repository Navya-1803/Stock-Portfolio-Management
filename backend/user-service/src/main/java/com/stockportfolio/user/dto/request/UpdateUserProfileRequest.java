package com.stockportfolio.user.dto.request;

import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record UpdateUserProfileRequest(
        @Size(min = 1, max = 100, message = "Full name must contain 1 to 100 characters")
        String fullName,
        @Size(max = 64, message = "Timezone must not exceed 64 characters")
        String timezone,
        @Pattern(regexp = "^[A-Za-z]{3}$", message = "Currency must be a 3-letter ISO currency code")
        String preferredCurrency,
        @Pattern(regexp = "^(dd-MM-yyyy|MM-dd-yyyy|yyyy-MM-dd)$", message = "Unsupported date format")
        String dateFormat,
        @Pattern(regexp = "^(INTERNATIONAL|INDIAN)$", message = "Number format must be INTERNATIONAL or INDIAN")
        String numberFormat,
        @Pattern(regexp = "^(LIGHT|DARK|SYSTEM)$", message = "Theme must be LIGHT, DARK or SYSTEM")
        String theme,
        Boolean emailNotifications,
        Boolean inAppNotifications,
        Boolean pushNotifications
) { }
