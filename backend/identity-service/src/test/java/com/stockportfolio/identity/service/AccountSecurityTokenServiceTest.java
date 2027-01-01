package com.stockportfolio.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.stockportfolio.identity.config.AccountSecurityTokenProperties;
import com.stockportfolio.identity.entity.AccountSecurityToken;
import com.stockportfolio.identity.entity.User;
import com.stockportfolio.identity.enums.TokenPurpose;
import com.stockportfolio.identity.exception.InvalidAccountSecurityTokenException;
import com.stockportfolio.identity.repository.AccountSecurityTokenRepository;
import com.stockportfolio.identity.repository.UserRepository;

@ExtendWith(MockitoExtension.class)
class AccountSecurityTokenServiceTest {

    private static final Long USER_ID = 1L;

    private static final String RAW_TOKEN = "A".repeat(43);

    @Mock
    private AccountSecurityTokenRepository tokenRepository;

    @Mock
    private UserRepository userRepository;

    private AccountSecurityTokenService tokenService;

    private User user;

    @BeforeEach
    void setUp() {

        AccountSecurityTokenProperties properties =
                new AccountSecurityTokenProperties();

        tokenService = new AccountSecurityTokenService(
                tokenRepository,
                userRepository,
                properties
        );

        user = new User();
        user.setId(USER_ID);
        user.setEmail("test@example.com");
    }

    @Test
    void issueTokenStoresHashedToken() {

        when(userRepository.findByIdForUpdate(USER_ID))
                .thenReturn(Optional.of(user));

        when(tokenRepository.findOutstandingTokensForUpdate(
                USER_ID, TokenPurpose.PASSWORD_RESET))
                .thenReturn(List.of());

        String rawToken = tokenService.issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET
        );

        ArgumentCaptor<AccountSecurityToken> captor =
                ArgumentCaptor.forClass(AccountSecurityToken.class);

        verify(tokenRepository).save(captor.capture());

        AccountSecurityToken savedToken = captor.getValue();

        assertEquals(43, rawToken.length());
        assertEquals(64, savedToken.getTokenHash().length());

        assertNotEquals(rawToken, savedToken.getTokenHash());

        assertEquals(
                tokenService.hash(rawToken),
                savedToken.getTokenHash()
        );

        assertEquals(
                TokenPurpose.PASSWORD_RESET,
                savedToken.getPurpose()
        );

        assertEquals(
                savedToken.getCreatedAt().plusMinutes(15),
                savedToken.getExpiresAt()
        );
    }

    @Test
    void issueTokenRevokesPreviousTokens() {

        AccountSecurityToken oldToken =
                new AccountSecurityToken();

        when(userRepository.findByIdForUpdate(USER_ID))
                .thenReturn(Optional.of(user));

        when(tokenRepository.findOutstandingTokensForUpdate(
                USER_ID, TokenPurpose.PASSWORD_RESET))
                .thenReturn(List.of(oldToken));

        tokenService.issueToken(
                USER_ID,
                TokenPurpose.PASSWORD_RESET
        );

        assertNotNull(oldToken.getRevokedAt());

        verify(tokenRepository)
                .save(any(AccountSecurityToken.class));
    }

    @Test
    void consumeTokenMarksTokenAsUsed() {

        AccountSecurityToken token = validToken();

        mockTokenLookup(token);

        User result = tokenService.consumeToken(
                RAW_TOKEN,
                TokenPurpose.PASSWORD_RESET
        );

        assertEquals(USER_ID, result.getId());

        assertNotNull(token.getUsedAt());
    }

    @Test
    void consumeTokenRejectsExpiredToken() {

        AccountSecurityToken token = validToken();

        token.setExpiresAt(
                LocalDateTime.now().minusMinutes(1)
        );

        mockTokenLookup(token);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> tokenService.consumeToken(
                        RAW_TOKEN,
                        TokenPurpose.PASSWORD_RESET
                )
        );
    }

    @Test
    void consumeTokenRejectsUsedToken() {

        AccountSecurityToken token = validToken();

        token.setUsedAt(LocalDateTime.now());

        mockTokenLookup(token);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> tokenService.consumeToken(
                        RAW_TOKEN,
                        TokenPurpose.PASSWORD_RESET
                )
        );
    }

    @Test
    void consumeTokenRejectsRevokedToken() {

        AccountSecurityToken token = validToken();

        token.setRevokedAt(LocalDateTime.now());

        mockTokenLookup(token);

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> tokenService.consumeToken(
                        RAW_TOKEN,
                        TokenPurpose.PASSWORD_RESET
                )
        );
    }

    @Test
    void consumeTokenRejectsInvalidFormat() {

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> tokenService.consumeToken(
                        "invalid-token",
                        TokenPurpose.PASSWORD_RESET
                )
        );
    }

    @Test
    void consumeTokenRejectsIncorrectPurpose() {

        String hash = tokenService.hash(RAW_TOKEN);

        when(tokenRepository.findUserIdByTokenHashAndPurpose(
                hash, TokenPurpose.EMAIL_VERIFICATION))
                .thenReturn(Optional.empty());

        assertThrows(
                InvalidAccountSecurityTokenException.class,
                () -> tokenService.consumeToken(
                        RAW_TOKEN,
                        TokenPurpose.EMAIL_VERIFICATION
                )
        );
    }

    @Test
    void hashProducesConsistentSha256Value() {

        String firstHash = tokenService.hash(RAW_TOKEN);

        String secondHash = tokenService.hash(RAW_TOKEN);

        assertEquals(firstHash, secondHash);

        assertEquals(64, firstHash.length());

        assertTrue(firstHash.matches("[a-f0-9]{64}"));
    }

    private AccountSecurityToken validToken() {

        AccountSecurityToken token =
                new AccountSecurityToken();

        token.setUser(user);
        token.setPurpose(TokenPurpose.PASSWORD_RESET);
        token.setTokenHash(tokenService.hash(RAW_TOKEN));
        token.setExpiresAt(
                LocalDateTime.now().plusMinutes(15)
        );

        return token;
    }

    private void mockTokenLookup(AccountSecurityToken token) {

        String hash = tokenService.hash(RAW_TOKEN);

        when(tokenRepository.findUserIdByTokenHashAndPurpose(
                hash, TokenPurpose.PASSWORD_RESET))
                .thenReturn(Optional.of(USER_ID));

        when(userRepository.findByIdForUpdate(USER_ID))
                .thenReturn(Optional.of(user));

        when(tokenRepository.findByTokenHashAndPurposeForUpdate(
                hash, TokenPurpose.PASSWORD_RESET))
                .thenReturn(Optional.of(token));
    }
}