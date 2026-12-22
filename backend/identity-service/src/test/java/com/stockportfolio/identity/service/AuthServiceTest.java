package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.dto.RegisterRequest;
import com.stockportfolio.identity.dto.RegisterResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.EmailAlreadyExistsException;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    private static final LocalDateTime CREATED_AT = LocalDateTime.of(2026, 12, 21, 10, 0);

    @Mock
    private UserRepository userRepository;

    private BCryptPasswordEncoder passwordEncoder;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        authService = new AuthService(userRepository, passwordEncoder);
    }

    @Test
    void registerSavesUserWithBcryptHashAndDefaults() {
        RegisterRequest request = RegisterRequest.builder()
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .password("StrongPassword@123")
                .build();

        when(userRepository.existsByEmail(request.getEmail())).thenReturn(false);
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> {
            User user = invocation.getArgument(0);
            ReflectionTestUtils.setField(user, "id", 1L);
            ReflectionTestUtils.setField(user, "createdAt", CREATED_AT);
            return user;
        });

        RegisterResponse response = authService.register(request);

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        User saved = userCaptor.getValue();

        assertAll(
                () -> assertNotEquals(request.getPassword(), saved.getPassword()),
                () -> assertTrue(passwordEncoder.matches(request.getPassword(), saved.getPassword())),
                () -> assertEquals(Role.USER, saved.getRole()),
                () -> assertEquals(UserStatus.ACTIVE, saved.getStatus()),
                () -> assertEquals("Utakarsh Jain", saved.getName()),
                () -> assertEquals("utakarsh@example.com", saved.getEmail()),
                () -> assertEquals(1L, response.getId()),
                () -> assertEquals("Utakarsh Jain", response.getName()),
                () -> assertEquals("utakarsh@example.com", response.getEmail()),
                () -> assertEquals(Role.USER, response.getRole()),
                () -> assertEquals(UserStatus.ACTIVE, response.getStatus()),
                () -> assertEquals(CREATED_AT, response.getCreatedAt())
        );
        assertNotNull(saved.getPassword());
    }

    @Test
    void registerRejectsDuplicateEmailAndDoesNotSave() {
        RegisterRequest request = RegisterRequest.builder()
                .name("Utakarsh Jain")
                .email("utakarsh@example.com")
                .password("StrongPassword@123")
                .build();

        when(userRepository.existsByEmail(request.getEmail())).thenReturn(true);

        assertThrows(EmailAlreadyExistsException.class, () -> authService.register(request));
        verify(userRepository, never()).save(any(User.class));
    }
}
