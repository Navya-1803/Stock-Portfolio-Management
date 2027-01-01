package com.stockportfolio.identity.security;

import java.io.IOException;
import java.util.List;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.repository.UserRepository;
import com.stockportfolio.identity.service.JwtService;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String AUTHORIZATION_HEADER =
            "Authorization";

    private static final String BEARER_PREFIX =
            "Bearer ";

    private final JwtService jwtService;

    private final UserRepository userRepository;

    public JwtAuthenticationFilter(
            JwtService jwtService,
            UserRepository userRepository) {

        this.jwtService = jwtService;

        this.userRepository = userRepository;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain)
            throws ServletException, IOException {

        String header = request.getHeader(
                AUTHORIZATION_HEADER
        );

        if (header != null
                && header.startsWith(BEARER_PREFIX)) {

            String token = header
                    .substring(BEARER_PREFIX.length())
                    .trim();

            if (!token.isEmpty()) {

                try {

                    // Parse and validate the JWT access token

                    Claims claims =
                            jwtService.parseAccessToken(token);

                    Long userId = parseUserId(claims);

                    if (userId != null) {

                        User user = userRepository
                                .findById(userId)
                                .orElse(null);

                        // Authenticate active, verified users with current sessions

                        if (user != null
                                && user.getStatus() == UserStatus.ACTIVE
                                && user.getRole() != null
                                && user.isEmailVerified()
                                && jwtService.isCurrentSession(claims, user)) {

                            AuthenticatedUser principal =
                                    new AuthenticatedUser(
                                            user.getId(),
                                            user.getEmail(),
                                            user.getRole()
                                    );

                            UsernamePasswordAuthenticationToken authentication =
                                    new UsernamePasswordAuthenticationToken(
                                            principal,
                                            null,
                                            List.of(
                                                    new SimpleGrantedAuthority(
                                                            "ROLE_" + user.getRole().name()
                                                    )
                                            )
                                    );

                            authentication.setDetails(
                                    new WebAuthenticationDetailsSource()
                                            .buildDetails(request)
                            );

                            SecurityContextHolder.getContext()
                                    .setAuthentication(authentication);

                        } else {

                            SecurityContextHolder.clearContext();
                        }

                    } else {

                        SecurityContextHolder.clearContext();
                    }

                } catch (JwtException | IllegalArgumentException ex) {

                    SecurityContextHolder.clearContext();
                }

            } else {

                SecurityContextHolder.clearContext();
            }
        }

        filterChain.doFilter(request, response);
    }

    // Extract the authenticated user ID from JWT subject

    private Long parseUserId(Claims claims) {

        String subject = claims.getSubject();

        if (subject == null || subject.isBlank()) {

            return null;
        }

        return Long.valueOf(subject);
    }
}