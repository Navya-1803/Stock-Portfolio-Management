package com.stockportfolio.user.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.stockportfolio.user.dto.request.CreateUserProfileRequest;
import com.stockportfolio.user.dto.request.UpdateUserProfileRequest;
import com.stockportfolio.user.entity.UserProfile;
import com.stockportfolio.user.exception.InvalidTimezoneException;
import com.stockportfolio.user.exception.ProfileAlreadyExistsException;
import com.stockportfolio.user.exception.ProfileNotFoundException;
import com.stockportfolio.user.repository.UserProfileRepository;
import com.stockportfolio.user.security.AuthenticatedUser;

@ExtendWith(MockitoExtension.class)
class UserProfileServiceTest {
    @Mock UserProfileRepository repository;
    @InjectMocks UserProfileService service;
    private AuthenticatedUser user;

    @BeforeEach void setUp() { user = new AuthenticatedUser(7L, "navya@example.com", "USER"); }

    @Test void createProfileUsesAuthenticatedIdentityAndDefaults() {
        when(repository.existsById(7L)).thenReturn(false);
        when(repository.save(any(UserProfile.class))).thenAnswer(inv -> {
            UserProfile p = inv.getArgument(0); p.setCreatedAt(java.time.LocalDateTime.now()); p.setUpdatedAt(p.getCreatedAt()); return p;
        });
        var result = service.create(user, new CreateUserProfileRequest("Navya Raj"));
        assertEquals(7L, result.userId());
        assertEquals("navya@example.com", result.email());
        assertEquals("Navya Raj", result.fullName());
        assertEquals("INR", result.preferredCurrency());
        assertEquals("Asia/Kolkata", result.timezone());
        verify(repository).save(any(UserProfile.class));
    }

    @Test void createProfileRejectsDuplicate() {
        when(repository.existsById(7L)).thenReturn(true);
        assertThrows(ProfileAlreadyExistsException.class,
                () -> service.create(user, new CreateUserProfileRequest("Navya Raj")));
        verify(repository, never()).save(any());
    }

    @Test void getProfileReturns404WhenMissing() {
        when(repository.findById(7L)).thenReturn(Optional.empty());
        assertThrows(ProfileNotFoundException.class, () -> service.getMyProfile(7L));
    }

    @Test void updateChangesOnlySuppliedPreferences() {
        UserProfile p = profile();
        when(repository.findById(7L)).thenReturn(Optional.of(p));
        when(repository.save(any(UserProfile.class))).thenAnswer(inv -> inv.getArgument(0));
        var request = new UpdateUserProfileRequest(null, "Asia/Kolkata", "usd", null,
                "INDIAN", "DARK", false, true, null);
        var result = service.updateMyProfile(7L, request);
        assertEquals("USD", result.preferredCurrency());
        assertEquals("INDIAN", result.numberFormat());
        assertEquals("DARK", result.theme());
        assertFalse(result.emailNotifications());
        assertTrue(result.inAppNotifications());
        assertFalse(result.pushNotifications());
    }

    @Test void updateRejectsUnknownTimezone() {
        when(repository.findById(7L)).thenReturn(Optional.of(profile()));
        var request = new UpdateUserProfileRequest(null, "Not/A_Timezone", null, null, null, null, null, null, null);
        assertThrows(InvalidTimezoneException.class, () -> service.updateMyProfile(7L, request));
        verify(repository, never()).save(any());
    }

    @Test void oneUserCannotReadAnotherUsersProfile() {
        when(repository.findById(8L)).thenReturn(Optional.empty());
        assertThrows(ProfileNotFoundException.class, () -> service.getMyProfile(8L));
    }

    private UserProfile profile() {
        UserProfile p = new UserProfile(); p.setUserId(7L); p.setEmail("navya@example.com"); p.setFullName("Navya Raj");
        return p;
    }
}
