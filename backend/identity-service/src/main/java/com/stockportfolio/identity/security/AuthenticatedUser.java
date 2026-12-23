package com.stockportfolio.identity.security;

import com.stockportfolio.identity.enums.Role;

public record AuthenticatedUser(Long id, String email, Role role) {
}
