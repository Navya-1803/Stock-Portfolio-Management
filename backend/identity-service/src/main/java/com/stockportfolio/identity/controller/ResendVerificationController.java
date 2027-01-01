package com.stockportfolio.identity.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockportfolio.identity.dto.ResendVerificationRequest;
import com.stockportfolio.identity.dto.ResendVerificationResponse;
import com.stockportfolio.identity.service.ResendVerificationService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/auth")
public class ResendVerificationController {

    private final ResendVerificationService resendVerificationService;

    public ResendVerificationController(
            ResendVerificationService resendVerificationService) {

        this.resendVerificationService =
                resendVerificationService;
    }

    // Request a new account verification email

    @PostMapping("/resend-verification")
    public ResponseEntity<ResendVerificationResponse> resendVerification(
            @Valid @RequestBody ResendVerificationRequest request) {

        ResendVerificationResponse response =
                resendVerificationService.resendVerification(request);

        return ResponseEntity.accepted().body(response);
    }
}