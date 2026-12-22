package com.stockportfolio.identity.repository;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    private User user(String email) {
        User user = new User();
        user.setName("Repository Test User");
        user.setEmail(email);
        user.setPassword("hashed-password-placeholder");
        return user;
    }
}
