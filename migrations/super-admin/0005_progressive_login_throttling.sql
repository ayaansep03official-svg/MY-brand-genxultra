-- Progressive account + IP throttling. No permanent or fixed-duration IP bans.
CREATE TABLE IF NOT EXISTS super_admin_login_throttles (
  scope TEXT NOT NULL CHECK (scope IN ('account', 'ip')),
  key_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  last_attempt_at INTEGER NOT NULL,
  PRIMARY KEY (scope, key_hash)
);
CREATE INDEX IF NOT EXISTS idx_login_throttles_last_attempt
  ON super_admin_login_throttles(last_attempt_at);
