
package com.stockportfolio.user.repository;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceException;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;

import com.stockportfolio.user.entity.UserProfile;

@DataJpaTest
class UserProfileRepositoryTest {

    @Autowired
    UserProfileRepository repository;

    @Autowired
    EntityManager entityManager;

    @Test
    void savesAndFindsProfileByIdentityUserId() {
        UserProfile profile = new UserProfile();
        profile.setUserId(101L);
        profile.setEmail("test101@example.com");
        profile.setFullName("Repository Test");

        UserProfile saved = repository.saveAndFlush(profile);

        assertEquals(101L, saved.getUserId());
        assertTrue(repository.findById(101L).isPresent());
        assertEquals("INR", repository.findById(101L).orElseThrow().getPreferredCurrency());
    }

    @Test
    void profileIdIsUniquePerIdentityUser() {
        UserProfile first = new UserProfile();
        first.setUserId(102L);
        first.setEmail("first@example.com");
        first.setFullName("First");

        repository.saveAndFlush(first);

        UserProfile duplicate = new UserProfile();
        duplicate.setUserId(102L);
        duplicate.setEmail("second@example.com");
        duplicate.setFullName("Second");

        assertThrows(PersistenceException.class, () -> {
            entityManager.persist(duplicate);
            entityManager.flush();
        });
    }
}
