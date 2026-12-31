package com.stockportfolio.user.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockportfolio.user.dto.request.CreateUserProfileRequest;
import com.stockportfolio.user.dto.request.UpdateUserProfileRequest;
import com.stockportfolio.user.dto.response.UserProfileResponse;
import com.stockportfolio.user.security.AuthenticatedUser;
import com.stockportfolio.user.service.UserProfileService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/users/me")
public class UserProfileController {
    private final UserProfileService service;
    public UserProfileController(UserProfileService service) { this.service = service; }

    @PostMapping
    public ResponseEntity<UserProfileResponse> create(@AuthenticationPrincipal AuthenticatedUser user,
                                                       @Valid @RequestBody CreateUserProfileRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(service.create(user, request));
    }

    @GetMapping
    public UserProfileResponse getMyProfile(@AuthenticationPrincipal AuthenticatedUser user) {
        return service.getMyProfile(user.id());
    }

    @PatchMapping
    public UserProfileResponse updateMyProfile(@AuthenticationPrincipal AuthenticatedUser user,
                                                @Valid @RequestBody UpdateUserProfileRequest request) {
        return service.updateMyProfile(user.id(), request);
    }
}
