-- Add session version for access token invalidation

ALTER TABLE users
ADD COLUMN session_version BIGINT NOT NULL DEFAULT 0;