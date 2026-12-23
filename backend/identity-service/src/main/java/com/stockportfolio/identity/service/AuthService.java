package com.stockportfolio.identity.service;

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
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.EmailAlreadyExistsException;
import com.stockportfolio.identity.exception.InvalidCredentialsException;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       RefreshTokenService refreshTokenService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
    }

    public RegisterResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new EmailAlreadyExistsException(request.getEmail());
        }

        User user = new User();
        user.setName(request.getName());
        user.setEmail(request.getEmail());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(Role.USER);
        user.setStatus(UserStatus.ACTIVE);

        User saved = userRepository.save(user);

        return RegisterResponse.builder()
                .id(saved.getId())
                .name(saved.getName())
                .email(saved.getEmail())
                .role(saved.getRole())
                .status(saved.getStatus())
                .createdAt(saved.getCreatedAt())
                .build();
    }

    public LoginResponse login(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(InvalidCredentialsException::new);

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new InvalidCredentialsException();
        }

        if (user.getStatus() != UserStatus.ACTIVE) {
            throw new InvalidCredentialsException();
        }

        String refreshToken = refreshTokenService.generateAndPersist(user);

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
                refreshTokenService.rotate(request.getRefreshToken());

        return RefreshResponse.builder()
                .accessToken(jwtService.generateAccessToken(rotation.user()))
                .refreshToken(rotation.rawRefreshToken())
                .tokenType("Bearer")
                .expiresIn(jwtService.getAccessTokenExpirySeconds())
                .build();
    }

    public LogoutResponse logout(LogoutRequest request, Long authenticatedUserId) {
        refreshTokenService.revoke(request.getRefreshToken(), authenticatedUserId);
        return LogoutResponse.builder()
                .message("Logged out successfully")
                .build();
    }
}
