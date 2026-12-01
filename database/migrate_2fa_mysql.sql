-- Run once as a database administrator against an existing Bluehaven database.
USE secure_login_db;

ALTER TABLE users
    ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN two_factor_secret VARCHAR(255) NULL,
    ADD COLUMN two_factor_pending_secret VARCHAR(255) NULL;
