# GenXultra Super Admin System

This feature is developed separately from the existing Admin Panel. It must use its own D1 database and R2 bucket.

## Security model

- Private entry path: `/super-admin-panel-<secret>`. The path secret is stored only in Cloudflare environment secrets. It is an extra obscurity layer, not authentication.
- Every API independently validates the secret path and server-side session.
- Admin dashboard HTML is not sent to unauthenticated visitors.
- Passwords use PBKDF2-SHA256 with unique salts. Session tokens are random, stored as hashes, HttpOnly, Secure, SameSite=Strict, and expire after eight hours.
- Login attempts are rate-limited by hashed client IP. Six failures in 15 minutes trigger a 15-minute lock.
- Cloudflare Turnstile verification is mandatory for login.
- TOTP MFA is supported. Authenticator secrets are encrypted at rest with AES-GCM using `SUPER_ADMIN_TOTP_ENCRYPTION_KEY`. Enabling MFA creates ten high-entropy, single-use recovery codes; only their SHA-256 hashes are stored. Recovery-code rotation requires the current password and TOTP code.
- Recovery codes are shown only once after MFA enrollment or rotation. Store them offline; each code can be used once. A used recovery code is recorded in the security activity log.
- Mutating API requests require a same-origin Origin header and a valid session.
- Responses use no-store, CSP, anti-framing, no-sniff, HSTS, permissions, and cross-origin security headers.
- Media is stored in a private R2 bucket. Uploads are limited to 25 MB and checked against file signatures. SVG/HTML uploads are rejected.

## Cloudflare setup — not yet performed

Configure both Production and Preview environments where applicable:

1. Create a new D1 database and bind it as `SUPER_ADMIN_DB`. Never reuse `WEBSTUDIO_DB`.
2. Create a private R2 bucket and bind it as `SUPER_ADMIN_R2`. Do not enable public bucket access.
3. Create a Cloudflare Turnstile widget for the exact Super Admin hostname. Add:
   - Secret `SUPER_ADMIN_TURNSTILE_SECRET`
   - Variable `SUPER_ADMIN_TURNSTILE_SITE_KEY`
4. Add secret `SUPER_ADMIN_PATH_SECRET` with at least 20 random characters.
5. Add secret `SUPER_ADMIN_EMAIL` for the initial administrator.
6. Add secret `SUPER_ADMIN_PASSWORD` for the initial administrator. It is not committed to Git.
7. Add secret `SUPER_ADMIN_TOTP_ENCRYPTION_KEY` with at least 32 random characters. Back it up securely and never rotate it while MFA is enabled; losing it prevents decrypting enrolled authenticator secrets.

The first successful login with the configured email and password creates the initial administrator. Later logins use the stored password hash. Turnstile must be configured before login can succeed.

## D1 migrations

Apply migrations in order to the new, separate database only:

```sh
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0001_initial_schema.sql
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0002_totp_mfa.sql
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0003_legacy_workspace_features.sql
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0004_mfa_recovery_codes.sql
```

Do not run these migrations against the existing website database.

## Implemented

- Separate Super Admin login and dashboard routes.
- PBKDF2 password hashing, hashed server-side sessions, logout, and rate limiting.
- Mandatory Cloudflare Turnstile challenge on login.
- TOTP MFA enrollment, encrypted secret storage, authenticator verification, one-time recovery codes, and password+TOTP-protected recovery-code rotation.
- Client and website create/list/edit/delete management.
- Page and page-section management.
- Private R2 upload, authenticated retrieval, and deletion.
- Activity log API and read-only dashboard viewer with bounded pagination.
- Domain price manager (create/update, hide/show, delete) in the separate Super Admin database.
- Client request tracker (create, status updates, delete).
- Website update/publishing workspace for repository, preview, and deployment links; actual deployment remains in the hosting platform.
- Server-side session checks on every protected API.

## Verification status

A GitHub Actions static-check workflow and Node-based checks have been added for module syntax, login-only HTML delivery, dashboard script parsing, password hashing, origin validation, TOTP, and encrypted TOTP. The GitHub Actions static-check workflow passed on commit `d369560572fb0d543643c6842e83994e40f9866d`. Cloudflare runtime tests have not been run. D1 migrations, R2 binding, Turnstile widget, secrets, and deployment have not been configured. No production deployment or merge to `main` has been performed.

## Database tables

`super_admins`, `super_admin_login_attempts`, `super_admin_sessions`, `mfa_recovery_codes`, `clients`, `websites`, `pages`, `page_sections`, `media`, `services`, `website_settings`, `activity_logs`, `domain_prices`, and `client_requests`.
