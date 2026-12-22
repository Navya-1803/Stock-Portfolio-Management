package com.stockportfolio.identity.repository;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;

import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;

@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class UserRepositoryTest {

    @Autowired
    private UserRepository userRepository;

    @Test
    void existsByEmailReturnsFalseWhenEmailDoesNotExist() {
        assertFalse(userRepository.existsByEmail("missing-user-" + System.nanoTime() + "@example.com"));
    }

    @Test
    void existsByEmailReturnsTrueAfterSavingUser() {
        String email = "repo-test-" + System.nanoTime() + "@example.com";

        userRepository.saveAndFlush(user(email));

        assertTrue(userRepository.existsByEmail(email));
    }

    @Test
    void savePersistsUserWithDefaultsAndTimestamps() {
        String email = "repo-save-" + System.nanoTime() + "@example.com";

        User saved = userRepository.saveAndFlush(user(email));

        assertNotNull(saved.getId());
        assertEquals(Role.USER, saved.getRole());
        assertEquals(UserStatus.ACTIVE, saved.getStatus());
        assertNotNull(saved.getCreatedAt());
        assertNotNull(saved.getUpdatedAt());
        assertEquals(email, saved.getEmail());
    }

    @Test
    void findByEmailReturnsEmptyWhenEmailDoesNotExist() {
        Optional<User> found = userRepository.findByEmail("missing-user-" + System.nanoTime() + "@example.com");
        assertTrue(found.isEmpty());
    }

    @Test
    void findByEmailReturnsSavedUserWithPasswordHash() {
        String email = "repo-login-" + System.nanoTime() + "@example.com";
        String hash = "$2b$12$KIXQnhK9Y0kPBq3H6V5E9uZ/J0H2Z9mC3p0oFhH7yW1s9uG0y1y2O";
        User saved = userRepository.saveAndFlush(user(email, hash));

        Optional<User> found = userRepository.findByEmail(email);

        assertTrue(found.isPresent());
        assertEquals(saved.getId(), found.get().getId());
        assertEquals(hash, found.get().getPassword());
        assertEquals(UserStatus.ACTIVE, found.get().getStatus());
    }

    private User user(String email) {
        return user(email, "hashed-password-placeholder");
    }

    private User user(String email, String passwordHash) {
        User user = new User();
        user.setName("Repository Test User");
        user.setEmail(email);
        user.setPassword(passwordHash);
        return user;
    }
}
