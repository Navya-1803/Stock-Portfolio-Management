package com.stockportfolio.identity.dto;

import java.time.LocalDateTime;

import com.stockportfolio.identity.enums.Role;
import com.stockportfolio.identity.enums.UserStatus;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RegisterResponse {

    private Long id;
    private String name;
    private String email;
    private Role role;
    private UserStatus status;
    private LocalDateTime createdAt;
    private boolean emailVerified;
}
