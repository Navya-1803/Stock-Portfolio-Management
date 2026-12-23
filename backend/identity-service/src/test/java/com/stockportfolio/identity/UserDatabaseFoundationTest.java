package com.stockportfolio.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDateTime;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.UserRepository;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class UserDatabaseFoundationTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void enumConstantsMatchSpecification() {
        assertEquals(2, Role.values().length);
        assertEquals(Role.USER, Role.valueOf("USER"));
        assertEquals(Role.ADMIN, Role.valueOf("ADMIN"));

        assertEquals(3, UserStatus.values().length);
        assertEquals(UserStatus.ACTIVE, UserStatus.valueOf("ACTIVE"));
        assertEquals(UserStatus.INACTIVE, UserStatus.valueOf("INACTIVE"));
        assertEquals(UserStatus.BLOCKED, UserStatus.valueOf("BLOCKED"));
    }

    @Test
    void savingUserAppliesDefaultsAndPopulatesTimestamps() {
        User saved = userRepository.saveAndFlush(newUser("Default User", uniqueEmail()));

        assertNotNull(saved.getId());
        assertEquals(Role.USER, saved.getRole());
        assertEquals(UserStatus.ACTIVE, saved.getStatus());
        assertNotNull(saved.getCreatedAt());
        assertNotNull(saved.getUpdatedAt());
        assertFalse(saved.getCreatedAt().isAfter(LocalDateTime.now()));
    }

    @Test
    void explicitRoleAndStatusAreStoredAsStrings() {
        User user = newUser("Admin User", uniqueEmail());
        user.setRole(Role.ADMIN);
        user.setStatus(UserStatus.BLOCKED);

        User saved = userRepository.saveAndFlush(user);

        assertEquals("ADMIN", jdbcTemplate.queryForObject(
                "select role from users where id = ?", String.class, saved.getId()));
        assertEquals("BLOCKED", jdbcTemplate.queryForObject(
                "select status from users where id = ?", String.class, saved.getId()));
    }

    @Test
    void existsByEmailChecksPersistedEmail() {
        String email = uniqueEmail();

        assertFalse(userRepository.existsByEmail(email));

        userRepository.saveAndFlush(newUser("Lookup User", email));

        assertTrue(userRepository.existsByEmail(email));
    }

    @Test
    void duplicateEmailIsRejectedByDatabaseConstraint() {
        String email = uniqueEmail();
        userRepository.saveAndFlush(newUser("First User", email));

        assertThrows(DataIntegrityViolationException.class,
                () -> userRepository.saveAndFlush(newUser("Duplicate User", email)));
    }

    @Test
    void flywayMigrationCreatedExpectedSchema() {
        assertEquals(1, count("select count(*) from information_schema.tables "
                + "where table_schema = database() and table_name = 'users'"));
        assertEquals(1, count("select count(*) from information_schema.statistics "
                + "where table_schema = database() and table_name = 'users' and index_name = 'uk_users_email'"));
        assertEquals(1, count("select count(*) from information_schema.statistics "
                + "where table_schema = database() and table_name = 'users' and index_name = 'idx_users_status'"));

        assertEquals("V1__create_users_table.sql", jdbcTemplate.queryForObject(
                "select script from flyway_schema_history where version = '1'", String.class));
        assertEquals(1, jdbcTemplate.queryForObject(
                "select success from flyway_schema_history where version = '1'", Integer.class));
    }

    private User newUser(String name, String email) {
        User user = new User();
        user.setName(name);
        user.setEmail(email);
        user.setPassword("not-a-real-hash-yet");
        return user;
    }

    private String uniqueEmail() {
        return "be01-" + UUID.randomUUID() + "@example.com";
    }

    private int count(String sql) {
        Integer value = jdbcTemplate.queryForObject(sql, Integer.class);
        return value == null ? 0 : value;
    }
}
