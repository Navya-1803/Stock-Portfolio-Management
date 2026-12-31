package com.stockportfolio.user.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import com.stockportfolio.user.entity.UserProfile;

public interface UserProfileRepository extends JpaRepository<UserProfile, Long> { }
