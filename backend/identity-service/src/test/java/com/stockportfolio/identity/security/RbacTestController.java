package com.stockportfolio.identity.security;

import java.util.Map;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@TestConfiguration
@RestController
public class RbacTestController {

    @GetMapping("/api/test/role/user")
    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    public Map<String, Object> methodUserResource(Authentication authentication) {
        return principalInfo(authentication);
    }

    @GetMapping("/api/test/role/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> methodAdminResource(Authentication authentication) {
        return principalInfo(authentication);
    }

    @GetMapping("/api/user/ping")
    public Map<String, Object> urlUserResource(Authentication authentication) {
        return principalInfo(authentication);
    }

    @GetMapping("/api/admin/ping")
    public Map<String, Object> urlAdminResource(Authentication authentication) {
        return principalInfo(authentication);
    }

    private Map<String, Object> principalInfo(Authentication authentication) {
        AuthenticatedUser principal = (AuthenticatedUser) authentication.getPrincipal();
        return Map.of(
                "id", principal.id(),
                "email", principal.email(),
                "role", principal.role().name(),
                "authorities", authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority).toList());
    }
}
