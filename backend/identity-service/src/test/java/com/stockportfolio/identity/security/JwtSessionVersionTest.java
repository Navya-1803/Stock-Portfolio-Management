package com.stockportfolio.identity.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import org.springframework.security.core.context.SecurityContextHolder;

import com.stockportfolio.identity.config.JwtProperties;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.JwtService;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@ExtendWith(MockitoExtension.class)
class JwtSessionVersionTest {

    private static final String SECRET =
            "session-version-test-secret-at-least-32-bytes-long";

    @Mock
    private UserRepository userRepository;

    private JwtService jwtService;

    private JwtAuthenticationFilter jwtAuthenticationFilter;

    private User user;

    @BeforeEach
    void setUp() {

        JwtProperties properties = new JwtProperties();

        properties.setSecret(SECRET);

        properties.setAccessTokenExpirySeconds(900);

        jwtService = new JwtService(properties);

        jwtAuthenticationFilter =
                new JwtAuthenticationFilter(
                        jwtService,
                        userRepository
                );

        user = new User();

        user.setId(1L);

        user.setEmail("session-test@example.com");

        user.setRole(Role.USER);

        user.setStatus(UserStatus.ACTIVE);

        user.setEmailVerified(true);

        user.setSessionVersion(0L);

        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {

        SecurityContextHolder.clearContext();
    }

    // Verify that the generated JWT contains the current session version

    @Test
    void accessTokenContainsSessionVersion() {

        user.setSessionVersion(3L);

        String token = jwtService.generateAccessToken(user);

        Claims claims = jwtService.parseAccessToken(token);

        assertEquals(
                3L,
                ((Number) claims.get("sessionVersion")).longValue()
        );

        assertTrue(
                jwtService.isCurrentSession(claims, user)
        );
    }

    // Reject an access token after the user's session version changes

    @Test
    void oldSessionVersionIsRejected() {

        String oldToken =
                jwtService.generateAccessToken(user);

        user.setSessionVersion(1L);

        Claims claims =
                jwtService.parseAccessToken(oldToken);

        assertFalse(
                jwtService.isCurrentSession(claims, user)
        );
    }

    // Confirm that a new access token remains valid

    @Test
    void newSessionVersionIsAccepted() {

        user.setSessionVersion(1L);

        String newToken =
                jwtService.generateAccessToken(user);

        Claims claims =
                jwtService.parseAccessToken(newToken);

        assertTrue(
                jwtService.isCurrentSession(claims, user)
        );
    }

    // Test compatibility with tokens issued before session version support

    @Test
    void legacyTokenRejectedAfterPasswordReset() {

        String legacyToken = Jwts.builder()
                .subject("1")
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(new Date())
                .expiration(
                        Date.from(Instant.now().plusSeconds(900))
                )
                .signWith(
                        Keys.hmacShaKeyFor(
                                SECRET.getBytes(StandardCharsets.UTF_8)
                        )
                )
                .compact();

        Claims claims =
                jwtService.parseAccessToken(legacyToken);

        assertTrue(
                jwtService.isCurrentSession(claims, user)
        );

        user.setSessionVersion(1L);

        assertFalse(
                jwtService.isCurrentSession(claims, user)
        );
    }

    // Test rejection of unexpected session claim types

    @Test
    void invalidSessionVersionClaimIsRejected() {

        String token = Jwts.builder()
                .subject("1")
                .claim("sessionVersion", "0")
                .issuedAt(new Date())
                .expiration(
                        Date.from(Instant.now().plusSeconds(900))
                )
                .signWith(
                        Keys.hmacShaKeyFor(
                                SECRET.getBytes(StandardCharsets.UTF_8)
                        )
                )
                .compact();

        Claims claims = jwtService.parseAccessToken(token);

        assertFalse(
                jwtService.isCurrentSession(claims, user)
        );
    }

    // Test that the authentication filter rejects an outdated session

    @Test
    void authenticationFilterRejectsOldSessionVersion() throws Exception {

        String oldToken =
                jwtService.generateAccessToken(user);

        user.setSessionVersion(1L);

        when(userRepository.findById(1L))
                .thenReturn(Optional.of(user));

        MockHttpServletRequest request =
                new MockHttpServletRequest(
                        "GET",
                        "/api/user/ping"
                );

        request.addHeader(
                "Authorization",
                "Bearer " + oldToken
        );

        jwtAuthenticationFilter.doFilter(
                request,
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNull(
                SecurityContextHolder
                        .getContext()
                        .getAuthentication()
        );
    }

    // Test that the authentication filter accepts the current session

    @Test
    void authenticationFilterAcceptsCurrentSessionVersion()
            throws Exception {

        user.setSessionVersion(1L);

        String token =
                jwtService.generateAccessToken(user);

        when(userRepository.findById(1L))
                .thenReturn(Optional.of(user));

        MockHttpServletRequest request =
                new MockHttpServletRequest(
                        "GET",
                        "/api/user/ping"
                );

        request.addHeader(
                "Authorization",
                "Bearer " + token
        );

        jwtAuthenticationFilter.doFilter(
                request,
                new MockHttpServletResponse(),
                new MockFilterChain()
        );

        assertNotNull(
                SecurityContextHolder
                        .getContext()
                        .getAuthentication()
        );

        assertTrue(
                SecurityContextHolder
                        .getContext()
                        .getAuthentication()
                        .isAuthenticated()
        );
    }
}