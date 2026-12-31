package com.stockportfolio.user.security;

public record AuthenticatedUser(Long id, String email, String role) { }
