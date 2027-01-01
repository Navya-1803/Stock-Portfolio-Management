package com.stockportfolio.identity.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.stockportfolio.identity.entity.AccountSecurityToken;
import com.stockportfolio.identity.enums.TokenPurpose;

import jakarta.persistence.LockModeType;

public interface AccountSecurityTokenRepository
        extends JpaRepository<AccountSecurityToken, Long> {

    // Finds the user associated with the provided token
    @Query("""
            SELECT t.user.id
            FROM AccountSecurityToken t
            WHERE t.tokenHash = :tokenHash
            AND t.purpose = :purpose
            """)
    Optional<Long> findUserIdByTokenHashAndPurpose(
            @Param("tokenHash") String tokenHash,
            @Param("purpose") TokenPurpose purpose
    );

    // Locks the token while validating and consuming it
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT t
            FROM AccountSecurityToken t
            WHERE t.tokenHash = :tokenHash
            AND t.purpose = :purpose
            """)
    Optional<AccountSecurityToken> findByTokenHashAndPurposeForUpdate(
            @Param("tokenHash") String tokenHash,
            @Param("purpose") TokenPurpose purpose
    );

    // Finds all outstanding tokens of the specified purpose
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT t
            FROM AccountSecurityToken t
            WHERE t.user.id = :userId
            AND t.purpose = :purpose
            AND t.usedAt IS NULL
            AND t.revokedAt IS NULL
            """)
    List<AccountSecurityToken> findOutstandingTokensForUpdate(
            @Param("userId") Long userId,
            @Param("purpose") TokenPurpose purpose
    );
}