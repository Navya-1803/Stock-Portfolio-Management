package com.stockportfolio.identity.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockportfolio.identity.dto.ForgotPasswordRequest;
import com.stockportfolio.identity.dto.ForgotPasswordResponse;
import com.stockportfolio.identity.dto.ResetPasswordRequest;
import com.stockportfolio.identity.dto.ResetPasswordResponse;
import com.stockportfolio.identity.service.PasswordResetService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/auth")
public class PasswordResetController {

    private final PasswordResetService passwordResetService;

    public PasswordResetController(
            PasswordResetService passwordResetService) {

        this.passwordResetService = passwordResetService;
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<ForgotPasswordResponse> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request) {

        ForgotPasswordResponse response =
                passwordResetService.forgotPassword(request);

        return ResponseEntity.accepted().body(response);
    }

    @PostMapping("/reset-password")
    public ResponseEntity<ResetPasswordResponse> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request) {

        ResetPasswordResponse response =
                passwordResetService.resetPassword(request);

        return ResponseEntity.ok(response);
    }
}