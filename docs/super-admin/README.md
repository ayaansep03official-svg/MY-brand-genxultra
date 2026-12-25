# GenXultra Super Admin System

This feature is being developed separately from the existing Admin Panel.

## Isolation and security

- Existing Admin Panel routes and its WEBSTUDIO_DB binding remain separate.
- New system uses a separate Cloudflare D1 binding named SUPER_ADMIN_DB.
- The private entry URL format is /super-admin-panel-<secret>. The secret is read only from the Cloudflare Pages environment variable SUPER_ADMIN_PATH_SECRET; never commit it.
- Configure a random path secret with at least 20 characters. The path is an additional obscurity layer, not authentication.
- Every Super Admin API validates the secret path and independently checks the server-side session.
- Passwords are stored as PBKDF2-SHA-256 hashes with unique salts. Session tokens are random, stored hashed in D1, and expire after 8 hours.
- Login attempts are rate-limited per IP hash: six failures in a 15-minute window trigger a 15-minute lock. Login also requires a valid Cloudflare Turnstile challenge.\n- Optional TOTP MFA is supported. TOTP secrets are encrypted at rest with AES-GCM using SUPER_ADMIN_TOTP_ENCRYPTION_KEY; keep this key backed up and unchanged. Enabling MFA means authenticator codes are required at every new login. There are no recovery codes yet, so do not enable MFA until you have tested the authenticator and secured a backup device.
- Admin HTML and API responses are private/no-store. Responses include anti-framing, no-sniff, strict referrer, permissions, cross-origin isolation, HSTS, and restrictive CSP headers.
- State-changing API requests require a same-origin Origin header and a valid server-side session.
- Login throttling stores only a hash of the client IP. The lockout window resets after expiry.

## Cloudflare configuration (not yet performed)

In the Cloudflare Pages project settings, configure these Production and Preview values:

1. Create a new D1 database for this feature and bind it as SUPER_ADMIN_DB.
2. Add secret SUPER_ADMIN_PATH_SECRET (at least 20 random characters).
3. Add secret SUPER_ADMIN_EMAIL (the initial administrator email).
4. Add secret SUPER_ADMIN_PASSWORD (a strong initial password; it is never stored in Git).
5. Apply the migration below to the new database only.

The first successful login with the configured email and password creates the initial Super Admin record. After that, authentication uses the salted password hash stored in D1.

## Initial migration

File: migrations/super-admin/0001_initial_schema.sql

Apply only to a newly created, separate D1 database. Never run it against the old WEBSTUDIO_DB database. Run 0001 first, then 0002.

```sh
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0001_initial_schema.sql\nnpx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0002_totp_mfa.sql
```

The database creation, bindings, R2 bucket, Turnstile widget, secrets, and migrations are Cloudflare account actions and have not been performed by this GitHub work.

## Current implementation

- Secret-path login page and initial dashboard.
- Super Admin login, session check, and logout APIs.
- PBKDF2 password hashing and D1-backed sessions.
- IP-based login throttling.
- Client list and create APIs, with activity logging.
- Website list and create APIs, with client association and activity logging.
- Dashboard forms for adding, viewing, editing, and deleting clients and websites.
- Page creation and page-section add/edit/delete management.
- Private Cloudflare R2 media uploads (25 MB maximum), authenticated file retrieval, and deletion. Uploads validate MIME types against file signatures; SVG and HTML are not accepted. R2 bucket access must remain private.
- Activity log API with website/client/action filtering and bounded pagination, plus a read-only dashboard viewer.
- Separate schema for clients, websites, pages, page sections, media, services, settings, sessions, and activity logs.

Static JavaScript syntax parsing has passed for the changed files. Cloudflare runtime tests, D1 migration, bindings, secrets, and deployment are still pending.

## Database tables

- super_admins: administrator identities and salted password hashes
- super_admin_login_attempts: login throttling state (IP is stored as a hash)
- super_admin_sessions: server-validated sessions
- clients: client records
- websites: client website projects and deployment metadata
- pages, page_sections: editable page structure and content
- media: metadata for files stored in object storage
- services: website service/catalog entries
- website_settings: per-website settings
- activity_logs: administrative activity history

All client-owned website content is scoped through website_id; each future API must verify website/client scope on every request.
