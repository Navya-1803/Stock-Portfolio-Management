package com.stockportfolio.identity.service;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.dto.LoginRequest;
import com.stockportfolio.identity.dto.LoginResponse;
import com.stockportfolio.identity.dto.LogoutRequest;
import com.stockportfolio.identity.dto.LogoutResponse;
import com.stockportfolio.identity.dto.RefreshRequest;
import com.stockportfolio.identity.dto.RefreshResponse;
import com.stockportfolio.identity.dto.RegisterRequest;
import com.stockportfolio.identity.dto.RegisterResponse;
import com.stockportfolio.identity.dto.UserSummary;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.event.AccountSecurityEmailRequested;
import com.stockportfolio.identity.exception.EmailAlreadyExistsException;
import com.stockportfolio.identity.exception.EmailNotVerifiedException;
import com.stockportfolio.identity.exception.InvalidCredentialsException;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class AuthService {

    private final UserRepository userRepository;

    private final PasswordEncoder passwordEncoder;

    private final JwtService jwtService;

    private final RefreshTokenService refreshTokenService;

    private final AccountSecurityTokenService tokenService;

    private final ApplicationEventPublisher eventPublisher;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            AccountSecurityTokenService tokenService,
            ApplicationEventPublisher eventPublisher) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.tokenService = tokenService;
        this.eventPublisher = eventPublisher;
    }

    // Register a new user and initiate email verification
    @Transactional
    public RegisterResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {

            throw new EmailAlreadyExistsException(
                    request.getEmail()
            );
        }

        User user = new User();

        user.setName(request.getName());
        user.setEmail(request.getEmail());

        user.setPassword(
                passwordEncoder.encode(request.getPassword())
        );

        user.setRole(Role.USER);
        user.setStatus(UserStatus.ACTIVE);

        // Newly registered users must verify their email
        user.setEmailVerified(false);

        User saved = userRepository.save(user);

        // Generate the email verification token
        String rawToken = tokenService.issueToken(
                saved.getId(),
                TokenPurpose.EMAIL_VERIFICATION
        );

        // Request email verification delivery
        eventPublisher.publishEvent(
                new AccountSecurityEmailRequested(
                        saved.getId(),
                        saved.getEmail(),
                        rawToken,
                        TokenPurpose.EMAIL_VERIFICATION
                )
        );

        return RegisterResponse.builder()
                .id(saved.getId())
                .name(saved.getName())
                .email(saved.getEmail())
                .role(saved.getRole())
                .status(saved.getStatus())
                .emailVerified(saved.isEmailVerified())
                .createdAt(saved.getCreatedAt())
                .build();
    }

    // Authenticate a registered and verified user
    @Transactional
    public LoginResponse login(LoginRequest request) {

        User user = userRepository
                .findByEmailForUpdate(request.getEmail())
                .orElseThrow(InvalidCredentialsException::new);

        if (!passwordEncoder.matches(
                request.getPassword(),
                user.getPassword())) {

            throw new InvalidCredentialsException();
        }

        if (user.getStatus() != UserStatus.ACTIVE) {

            throw new InvalidCredentialsException();
        }

        // Prevent login before email verification
        if (!user.isEmailVerified()) {

            throw new EmailNotVerifiedException();
        }

        String refreshToken =
                refreshTokenService.generateAndPersist(user);

        return LoginResponse.builder()
                .accessToken(jwtService.generateAccessToken(user))
                .tokenType("Bearer")
                .expiresIn(jwtService.getAccessTokenExpirySeconds())
                .refreshToken(refreshToken)
                .user(UserSummary.builder()
                        .id(user.getId())
                        .name(user.getName())
                        .email(user.getEmail())
                        .role(user.getRole())
                        .build())
                .build();
    }

    @Transactional
    public RefreshResponse refresh(RefreshRequest request) {

        RefreshTokenService.RotationResult rotation =
                refreshTokenService.rotate(
                        request.getRefreshToken()
                );

        return RefreshResponse.builder()
                .accessToken(
                        jwtService.generateAccessToken(rotation.user())
                )
                .refreshToken(rotation.rawRefreshToken())
                .tokenType("Bearer")
                .expiresIn(jwtService.getAccessTokenExpirySeconds())
                .build();
    }

    public LogoutResponse logout(
            LogoutRequest request,
            Long authenticatedUserId) {

        refreshTokenService.revoke(
                request.getRefreshToken(),
                authenticatedUserId
        );

        return LogoutResponse.builder()
                .message("Logged out successfully")
                .build();
    }
}