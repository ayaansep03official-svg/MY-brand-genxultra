-- Workspace features migrated from the legacy Admin Panel.
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS domain_prices (
  id TEXT PRIMARY KEY,
  extension TEXT NOT NULL UNIQUE COLLATE NOCASE,
  price REAL NOT NULL CHECK (price >= 0 AND price <= 100000000),
  description TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS client_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT REFERENCES clients(id) ON DELETE SET NULL,
  website_id TEXT REFERENCES websites(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','in_progress','completed','cancelled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_client_requests_status ON client_requests(status,created_at);
CREATE INDEX IF NOT EXISTS idx_client_requests_client ON client_requests(client_id);
