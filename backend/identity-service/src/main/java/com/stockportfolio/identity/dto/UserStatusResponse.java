package com.stockportfolio.identity.dto;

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
public class UserStatusResponse {

    private Long id;
    private UserStatus status;
}
