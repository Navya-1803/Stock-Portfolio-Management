package com.stockportfolio.identity.exception;

public class InvalidNewPasswordException extends RuntimeException {

    public InvalidNewPasswordException() {
        super("Password must contain at least 8 characters "
                + "and must not exceed 72 UTF-8 bytes");
    }
}