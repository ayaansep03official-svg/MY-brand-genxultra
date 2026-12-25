-- Add encrypted TOTP-based MFA support. Apply after 0001.
ALTER TABLE super_admins ADD COLUMN totp_secret_ciphertext TEXT;
ALTER TABLE super_admins ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1));
