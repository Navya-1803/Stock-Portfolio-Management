package com.stockportfolio.identity.dto;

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

class RefreshRequestValidationTest {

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
        assertTrue(violations("raw-refresh-token").isEmpty());
    }

    @Test
    void nullRefreshTokenIsRejected() {
        assertTrue(properties(null).contains("refreshToken"));
    }

    @Test
    void blankRefreshTokenIsRejected() {
        assertTrue(properties("  ").contains("refreshToken"));
    }

    private Set<ConstraintViolation<RefreshRequest>> violations(String refreshToken) {
        return validator.validate(RefreshRequest.builder().refreshToken(refreshToken).build());
    }

    private Set<String> properties(String refreshToken) {
        return violations(refreshToken).stream()
                .map(violation -> violation.getPropertyPath().toString())
                .collect(Collectors.toSet());
    }
}
