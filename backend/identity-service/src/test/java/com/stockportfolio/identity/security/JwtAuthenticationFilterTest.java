package com.stockportfolio.identity.security;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.JwtService;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterTest {

    private static final String SECRET =
            "filter-unit-test-signing-key-at-least-32-bytes";

    private static final String OTHER_SECRET =
            "another-filter-test-key-at-least-32-bytes";

    @Mock
    private UserRepository userRepository;

    private JwtService jwtService;

    private JwtAuthenticationFilter filter;

    @BeforeEach
    void setUp() {

        jwtService = jwtService(SECRET, 900);

        filter = new JwtAuthenticationFilter(
                jwtService,
                userRepository
        );

        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {

        SecurityContextHolder.clearContext();
    }

    @Test
    void validBearerTokenAuthenticatesActiveUserFromDatabase()
            throws Exception {

        User dbUser = user(Role.USER, UserStatus.ACTIVE);

        when(userRepository.findById(42L))
                .thenReturn(Optional.of(dbUser));

        // Stale token role is ignored
        String token = jwtService.generateAccessToken(
                user(Role.ADMIN, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        Authentication auth =
                SecurityContextHolder.getContext().getAuthentication();

        AuthenticatedUser principal = assertInstanceOf(
                AuthenticatedUser.class,
                auth.getPrincipal()
        );

        assertAll(
                () -> assertTrue(auth.isAuthenticated()),

                () -> assertEquals(42L, principal.id()),

                () -> assertEquals(
                        "utakarsh@example.com", principal.email()),

                () -> assertEquals(Role.USER, principal.role()),

                () -> assertEquals(
                        "ROLE_USER",
                        auth.getAuthorities().iterator()
                                .next().getAuthority())
        );

        verify(userRepository).findById(42L);
    }

    @Test
    void adminRoleMapsToRoleAdminAuthorityFromDatabase()
            throws Exception {

        when(userRepository.findById(42L))
                .thenReturn(Optional.of(
                        user(Role.ADMIN, UserStatus.ACTIVE)
                ));

        String token = jwtService.generateAccessToken(
                user(Role.USER, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        Authentication auth =
                SecurityContextHolder.getContext().getAuthentication();

        AuthenticatedUser principal = assertInstanceOf(
                AuthenticatedUser.class,
                auth.getPrincipal()
        );

        assertAll(
                () -> assertTrue(auth.isAuthenticated()),

                () -> assertEquals(Role.ADMIN, principal.role()),

                () -> assertEquals(
                        "ROLE_ADMIN",
                        auth.getAuthorities().iterator()
                                .next().getAuthority())
        );
    }

    @Test
    void inactiveUserWithValidJwtIsRejected() throws Exception {

        when(userRepository.findById(42L))
                .thenReturn(Optional.of(
                        user(Role.USER, UserStatus.INACTIVE)
                ));

        String token = jwtService.generateAccessToken(
                user(Role.USER, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );
    }

    @Test
    void blockedUserWithValidJwtIsRejected() throws Exception {

        when(userRepository.findById(42L))
                .thenReturn(Optional.of(
                        user(Role.USER, UserStatus.BLOCKED)
                ));

        String token = jwtService.generateAccessToken(
                user(Role.USER, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );
    }

    @Test
    void missingUserRecordIsRejected() throws Exception {

        when(userRepository.findById(42L))
                .thenReturn(Optional.empty());

        String token = jwtService.generateAccessToken(
                user(Role.USER, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );
    }

    @Test
    void missingAuthorizationHeaderDoesNotAuthenticate()
            throws Exception {

        filter.doFilter(
                new MockHttpServletRequest(),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void invalidTokenIsRejected() throws Exception {

        String foreignToken = jwtService(OTHER_SECRET, 900)
                .generateAccessToken(
                        user(Role.USER, UserStatus.ACTIVE)
                );

        filter.doFilter(
                requestWith("Bearer " + foreignToken),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void expiredTokenIsRejected() throws Exception {

        String expiredToken = jwtService(SECRET, -10)
                .generateAccessToken(
                        user(Role.USER, UserStatus.ACTIVE)
                );

        filter.doFilter(
                requestWith("Bearer " + expiredToken),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void malformedTokenIsRejected() throws Exception {

        filter.doFilter(
                requestWith("Bearer not-a-jwt"),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void incorrectAuthorizationSchemeIsNotTreatedAsValidJwt()
            throws Exception {

        String token = jwtService.generateAccessToken(
                user(Role.USER, UserStatus.ACTIVE)
        );

        filter.doFilter(
                requestWith("Basic " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void emptyBearerTokenDoesNotAuthenticate() throws Exception {

        filter.doFilter(
                requestWith("Bearer    "),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void tokenWithInvalidSubjectDoesNotAuthenticate()
            throws Exception {

        String nonNumericSubject = Jwts.builder()
                .subject("not-a-number")
                .claim("email", "utakarsh@example.com")
                .claim("role", "USER")
                .issuedAt(new Date())
                .expiration(
                        Date.from(Instant.now().plusSeconds(900))
                )
                .signWith(Keys.hmacShaKeyFor(
                        SECRET.getBytes(StandardCharsets.UTF_8)
                ))
                .compact();

        filter.doFilter(
                requestWith("Bearer " + nonNumericSubject),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );

        verifyNoInteractions(userRepository);
    }

    @Test
    void invalidTokenClearsStaleSecurityContextAndContinuesChain()
            throws Exception {

        MockFilterChain chain = new MockFilterChain();

        SecurityContextHolder.getContext().setAuthentication(
                new org.springframework.security.authentication
                        .UsernamePasswordAuthenticationToken(
                                "old", null
                        )
        );

        filter.doFilter(
                requestWith("Bearer malformed.token.value"),
                new MockHttpServletResponse(),
                chain
        );

        assertAll(
                () -> assertNull(
                        SecurityContextHolder.getContext()
                                .getAuthentication()),

                () -> assertNotNull(
                        chain.getRequest(),
                        "Filter chain should still continue")
        );
    }

    @Test
    void unverifiedUserWithValidJwtIsRejected() throws Exception {

        User dbUser = user(Role.USER, UserStatus.ACTIVE);

        String token = jwtService.generateAccessToken(dbUser);

        dbUser.setEmailVerified(false);

        when(userRepository.findById(42L))
                .thenReturn(Optional.of(dbUser));

        filter.doFilter(
                requestWith("Bearer " + token),
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder.getContext().getAuthentication()
        );
    }

    private MockHttpServletRequest requestWith(
            String authorizationHeader) {

        MockHttpServletRequest request =
                new MockHttpServletRequest("GET", "/api/test/me");

        request.addHeader("Authorization", authorizationHeader);

        return request;
    }

    private JwtService jwtService(
            String secret,
            long expirySeconds) {

        JwtProperties properties = new JwtProperties();

        properties.setSecret(secret);

        properties.setAccessTokenExpirySeconds(expirySeconds);

        return new JwtService(properties);
    }

    private User user(Role role, UserStatus status) {

        User user = new User();

        ReflectionTestUtils.setField(user, "id", 42L);

        user.setEmail("utakarsh@example.com");
        user.setName("Utakarsh Jain");
        user.setRole(role);
        user.setStatus(status);
        user.setEmailVerified(true);

        return user;
    }
}