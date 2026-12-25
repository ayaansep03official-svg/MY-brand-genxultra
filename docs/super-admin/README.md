# GenXultra Super Admin System

This feature is being developed separately from the existing Admin Panel.

## Isolation and security

- Existing Admin Panel routes and its WEBSTUDIO_DB binding remain separate.
- New system uses a separate Cloudflare D1 binding named SUPER_ADMIN_DB.
- The private entry URL format is /super-admin-panel-<secret>. The secret is read only from the Cloudflare Pages environment variable SUPER_ADMIN_PATH_SECRET; never commit it.
- Configure a random path secret with at least 20 characters. The path is an additional obscurity layer, not authentication.
- Every Super Admin API validates the secret path and independently checks the server-side session.
- Passwords are stored as PBKDF2-SHA-256 hashes with unique salts. Session tokens are random, stored hashed in D1, and expire after 8 hours.
- Login attempts are rate-limited per IP hash: six failures in a 15-minute window trigger a 15-minute lock.
- Admin HTML responses are private/no-store and have restrictive security headers.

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

Apply only to a newly created, separate D1 database. Never run it against the old WEBSTUDIO_DB database.

```sh
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0001_initial_schema.sql
```

The database creation, binding, secret configuration, and migration execution are Cloudflare account actions and have not been performed by this GitHub work.

## Current implementation

- Secret-path login page and initial dashboard.
- Super Admin login, session check, and logout APIs.
- PBKDF2 password hashing and D1-backed sessions.
- IP-based login throttling.
- Client list and create APIs, with activity logging.
- Website list and create APIs, with client association and activity logging.
- Dashboard forms for adding and viewing clients and websites.
- Separate schema for clients, websites, pages, page sections, media, services, settings, sessions, and activity logs.

The current dashboard supports adding and listing clients and websites. Website editing, page/section editing, and media management are subsequent implementation steps.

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
