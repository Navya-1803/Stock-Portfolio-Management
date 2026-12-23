package com.stockportfolio.identity.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockportfolio.identity.dto.UpdateUserStatusRequest;
import com.stockportfolio.identity.dto.UserStatusResponse;
import com.stockportfolio.identity.service.UserAccountService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/admin/users")
public class AdminUserController {

    private final UserAccountService userAccountService;

    public AdminUserController(UserAccountService userAccountService) {
        this.userAccountService = userAccountService;
    }

    @PatchMapping("/{userId}/status")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<UserStatusResponse> updateStatus(@PathVariable Long userId,
                                                           @Valid @RequestBody UpdateUserStatusRequest request) {
        return ResponseEntity.ok(userAccountService.updateStatus(userId, request.getStatus()));
    }
}
