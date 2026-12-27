-- Persist the most recently accepted TOTP time-step to prevent replay.
-- Existing MFA secrets and recovery-code hashes are not modified.
ALTER TABLE super_admins ADD COLUMN last_totp_step INTEGER;
