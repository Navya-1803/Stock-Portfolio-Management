package com.stockportfolio.user.exception;

public class ProfileAlreadyExistsException extends RuntimeException {
    public ProfileAlreadyExistsException(Long userId) { super("Profile already exists for user " + userId); }
}
