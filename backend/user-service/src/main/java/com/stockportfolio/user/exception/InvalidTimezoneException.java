package com.stockportfolio.user.exception;

public class InvalidTimezoneException extends RuntimeException {
    public InvalidTimezoneException(String timezone) { super("Unsupported timezone: " + timezone); }
}
