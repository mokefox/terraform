-- Matching System Schema (MySQL 8.4+)
-- PII fields (email_enc, note_enc) are stored as AES-256-GCM AEAD ciphertexts
-- with per-row AAD and key-version tags. Lookups use HMAC-SHA256 blind indexes.

CREATE DATABASE IF NOT EXISTS matching_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE matching_db;

CREATE TABLE IF NOT EXISTS users (
  id              CHAR(36)     NOT NULL PRIMARY KEY,
  username        VARCHAR(32)  NOT NULL,
  email_enc       VARBINARY(512) NOT NULL,
  email_bidx      CHAR(64)     NOT NULL,
  note_enc        VARBINARY(1024) NULL,
  password_hash   VARCHAR(255) NOT NULL,
  rating          INT          NOT NULL DEFAULT 1500,
  region          VARCHAR(16)  NOT NULL DEFAULT 'ap-northeast-1',
  avatar_key      VARCHAR(128) NULL,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  UNIQUE KEY uk_users_username (username),
  UNIQUE KEY uk_users_email_bidx (email_bidx),
  INDEX idx_users_rating_region (region, rating)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS matches (
  id              CHAR(36)     NOT NULL PRIMARY KEY,
  mode            VARCHAR(32)  NOT NULL,
  region          VARCHAR(16)  NOT NULL,
  player1_id      CHAR(36)     NOT NULL,
  player2_id      CHAR(36)     NOT NULL,
  player1_rating  INT          NOT NULL,
  player2_rating  INT          NOT NULL,
  status          VARCHAR(24)  NOT NULL DEFAULT 'MATCHED',
  latency_ms      BIGINT       NOT NULL DEFAULT 0,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  INDEX idx_matches_player1 (player1_id, created_at),
  INDEX idx_matches_player2 (player2_id, created_at),
  INDEX idx_matches_created (created_at),
  CONSTRAINT fk_matches_p1 FOREIGN KEY (player1_id) REFERENCES users(id) ON DELETE RESTRICT,
  CONSTRAINT fk_matches_p2 FOREIGN KEY (player2_id) REFERENCES users(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
  id              CHAR(36)     NOT NULL PRIMARY KEY,
  event_type      VARCHAR(64)  NOT NULL,
  actor_id        CHAR(36)     NULL,
  payload_enc     VARBINARY(2048) NOT NULL,
  ip_hash         CHAR(64)     NOT NULL,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  INDEX idx_audit_event_time (event_type, created_at),
  INDEX idx_audit_actor (actor_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
