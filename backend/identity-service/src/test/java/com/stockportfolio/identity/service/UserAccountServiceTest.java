package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.dto.UserStatusResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.UserNotFoundException;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class UserAccountServiceTest {

    @Mock
    private UserRepository userRepository;

    private UserAccountService userAccountService;

    @BeforeEach
    void setUp() {
        userAccountService = new UserAccountService(userRepository);
    }

    @Test
    void adminCanChangeUserStatusToBlockedInactiveAndActive() {
        User user = user(UserStatus.ACTIVE);
        when(userRepository.findById(7L)).thenReturn(Optional.of(user));
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        UserStatusResponse blocked = userAccountService.updateStatus(7L, UserStatus.BLOCKED);
        assertEquals(UserStatus.BLOCKED, blocked.getStatus());

        UserStatusResponse inactive = userAccountService.updateStatus(7L, UserStatus.INACTIVE);
        assertEquals(UserStatus.INACTIVE, inactive.getStatus());

        UserStatusResponse active = userAccountService.updateStatus(7L, UserStatus.ACTIVE);
        assertEquals(UserStatus.ACTIVE, active.getStatus());
        assertEquals(7L, active.getId());
        assertEquals("utakarsh@example.com", user.getEmail());
        assertEquals(Role.USER, user.getRole());
    }

    @Test
    void nonexistentUserReturns404() {
        when(userRepository.findById(99L)).thenReturn(Optional.empty());

        assertThrows(UserNotFoundException.class, () -> userAccountService.updateStatus(99L, UserStatus.BLOCKED));
        verify(userRepository, never()).save(any(User.class));
    }

    private User user(UserStatus status) {
        User user = new User();
        ReflectionTestUtils.setField(user, "id", 7L);
        user.setName("Utakarsh Jain");
        user.setEmail("utakarsh@example.com");
        user.setPassword("hashed");
        user.setRole(Role.USER);
        user.setStatus(status);
        return user;
    }
}
