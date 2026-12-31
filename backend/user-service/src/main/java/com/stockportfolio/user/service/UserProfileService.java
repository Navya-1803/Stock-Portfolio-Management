package com.stockportfolio.user.service;

import java.time.DateTimeException;
import java.time.ZoneId;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.user.dto.request.CreateUserProfileRequest;
import com.stockportfolio.user.dto.request.UpdateUserProfileRequest;
import com.stockportfolio.user.dto.response.UserProfileResponse;
import com.stockportfolio.user.entity.UserProfile;
import com.stockportfolio.user.exception.InvalidTimezoneException;
import com.stockportfolio.user.exception.ProfileAlreadyExistsException;
import com.stockportfolio.user.exception.ProfileNotFoundException;
import com.stockportfolio.user.repository.UserProfileRepository;
import com.stockportfolio.user.security.AuthenticatedUser;

@Service
public class UserProfileService {
    private final UserProfileRepository repository;

    public UserProfileService(UserProfileRepository repository) { this.repository = repository; }

    @Transactional
    public UserProfileResponse create(AuthenticatedUser user, CreateUserProfileRequest request) {
        if (repository.existsById(user.id())) throw new ProfileAlreadyExistsException(user.id());
        UserProfile profile = new UserProfile();
        profile.setUserId(user.id());
        profile.setEmail(user.email());
        profile.setFullName(request.fullName().trim());
        return toResponse(repository.save(profile));
    }

    @Transactional(readOnly = true)
    public UserProfileResponse getMyProfile(Long userId) {
        return toResponse(findProfile(userId));
    }

    @Transactional
    public UserProfileResponse updateMyProfile(Long userId, UpdateUserProfileRequest request) {
        UserProfile profile = findProfile(userId);
        if (request.fullName() != null) profile.setFullName(request.fullName().trim());
        if (request.timezone() != null) {
            String zone = request.timezone().trim();
            try { ZoneId.of(zone); } catch (DateTimeException ex) { throw new InvalidTimezoneException(zone); }
            profile.setTimezone(zone);
        }
        if (request.preferredCurrency() != null) profile.setPreferredCurrency(request.preferredCurrency().toUpperCase());
        if (request.dateFormat() != null) profile.setDateFormat(request.dateFormat());
        if (request.numberFormat() != null) profile.setNumberFormat(request.numberFormat());
        if (request.theme() != null) profile.setTheme(request.theme());
        if (request.emailNotifications() != null) profile.setEmailNotifications(request.emailNotifications());
        if (request.inAppNotifications() != null) profile.setInAppNotifications(request.inAppNotifications());
        if (request.pushNotifications() != null) profile.setPushNotifications(request.pushNotifications());
        return toResponse(repository.save(profile));
    }

    private UserProfile findProfile(Long userId) {
        return repository.findById(userId).orElseThrow(() -> new ProfileNotFoundException(userId));
    }

    private UserProfileResponse toResponse(UserProfile p) {
        return new UserProfileResponse(p.getUserId(), p.getEmail(), p.getFullName(), p.isEmailVerified(),
                p.getAccountStatus(), p.getTimezone(), p.getPreferredCurrency(), p.getDateFormat(),
                p.getNumberFormat(), p.getTheme(), p.isEmailNotifications(), p.isInAppNotifications(),
                p.isPushNotifications(), p.getCreatedAt(), p.getUpdatedAt());
    }
}
