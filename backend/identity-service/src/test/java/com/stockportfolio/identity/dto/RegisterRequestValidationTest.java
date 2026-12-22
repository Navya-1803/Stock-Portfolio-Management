package com.stockportfolio.identity.dto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;

class RegisterRequestValidationTest {

    private static ValidatorFactory factory;
    private static Validator validator;

    @BeforeAll
    static void setUpValidator() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void closeValidator() {
        factory.close();
    }

    @Test
    void validRequestHasNoViolations() {
        assertTrue(violations(request("Utakarsh Jain", "utakarsh@example.com", "StrongPassword@123")).isEmpty());
    }

    @Test
    void blankNameIsRejected() {
        assertTrue(properties(request(" ", "utakarsh@example.com", "StrongPassword@123")).contains("name"));
    }

    @Test
    void blankEmailIsRejected() {
        assertTrue(properties(request("Utakarsh Jain", " ", "StrongPassword@123")).contains("email"));
    }

    @Test
    void invalidEmailFormatIsRejected() {
        assertTrue(properties(request("Utakarsh Jain", "not-an-email", "StrongPassword@123")).contains("email"));
    }

    @Test
    void blankPasswordIsRejected() {
        assertTrue(properties(request("Utakarsh Jain", "utakarsh@example.com", " ")).contains("password"));
    }

    @Test
    void passwordShorterThanEightCharactersIsRejected() {
        assertTrue(properties(request("Utakarsh Jain", "utakarsh@example.com", "short")).contains("password"));
        assertFalse(properties(request("Utakarsh Jain", "utakarsh@example.com", "StrongPassword@123"))
                .contains("password"));
    }

    private Set<ConstraintViolation<RegisterRequest>> violations(RegisterRequest request) {
        return validator.validate(request);
    }

    private Set<String> properties(RegisterRequest request) {
        return violations(request).stream()
                .map(violation -> violation.getPropertyPath().toString())
                .collect(Collectors.toSet());
    }

    private RegisterRequest request(String name, String email, String password) {
        return RegisterRequest.builder()
                .name(name)
                .email(email)
                .password(password)
                .build();
    }
}
