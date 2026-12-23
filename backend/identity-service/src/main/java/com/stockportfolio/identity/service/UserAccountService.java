package com.stockportfolio.identity.service;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockportfolio.identity.dto.UserStatusResponse;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.UserStatus;
import com.stockportfolio.identity.exception.UserNotFoundException;
import com.stockportfolio.identity.repository.UserRepository;

@Service
public class UserAccountService {

    private final UserRepository userRepository;

    public UserAccountService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Transactional
    public UserStatusResponse updateStatus(Long userId, UserStatus status) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException(userId));
        user.setStatus(status);
        User saved = userRepository.save(user);
        return UserStatusResponse.builder()
                .id(saved.getId())
                .status(saved.getStatus())
                .build();
    }
}
