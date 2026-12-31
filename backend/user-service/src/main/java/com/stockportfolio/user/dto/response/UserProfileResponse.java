package com.stockportfolio.user.dto.response;

import java.time.LocalDateTime;
import com.stockportfolio.user.enums.AccountStatus;

public record UserProfileResponse(
        Long userId,
        String email,
        String fullName,
        boolean emailVerified,
        AccountStatus accountStatus,
        String timezone,
        String preferredCurrency,
        String dateFormat,
        String numberFormat,
        String theme,
        boolean emailNotifications,
        boolean inAppNotifications,
        boolean pushNotifications,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) { }
