package com.stockportfolio.identity.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.stockportfolio.identity.entity.User;

public interface UserRepository extends JpaRepository<User, Long> {

    boolean existsByEmail(String email);
}
