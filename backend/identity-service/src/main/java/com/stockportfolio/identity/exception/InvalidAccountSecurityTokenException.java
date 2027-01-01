package com.stockportfolio.identity.exception;

public class InvalidAccountSecurityTokenException
        extends RuntimeException {

    public InvalidAccountSecurityTokenException() {
        super("Invalid or expired security token");
    }
}