CREATE TABLE account_security_tokens (
    id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    purpose VARCHAR(30) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    used_at DATETIME(6) NULL,
    revoked_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),

    CONSTRAINT uk_account_security_tokens_hash
        UNIQUE (token_hash),

    CONSTRAINT fk_account_security_tokens_user
        FOREIGN KEY (user_id) REFERENCES users(id),

    INDEX idx_account_security_tokens_user_purpose
        (user_id, purpose),

    INDEX idx_account_security_tokens_expires_at
        (expires_at)

) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
COLLATE=utf8mb4_0900_ai_ci;