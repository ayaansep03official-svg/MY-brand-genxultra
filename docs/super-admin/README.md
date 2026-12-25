# Super Admin foundation

This feature is being developed separately from the existing Admin Panel.

## Current boundaries

- Existing Admin Panel remains at its current routes and continues using the existing `WEBSTUDIO_DB` binding.
- The new Super Admin system will use a separate Cloudflare D1 database binding named `SUPER_ADMIN_DB`.
- The initial schema supports the first 10 client websites as the launch scope. It does not impose a hard 10-website database limit.
- Do not put the secret URL segment, passwords, session tokens, or other credentials in Git.
- A secret URL segment is only an obscurity layer. The Worker/Pages Function must still authenticate every request and protect every API server-side.

## Initial migration

File: `migrations/super-admin/0001_initial_schema.sql`

Apply this migration only to a newly created, separate D1 database. Do not apply it to the existing `WEBSTUDIO_DB` database because that database belongs to the old Admin Panel.

Example after creating the separate D1 database in Cloudflare:

```sh
npx wrangler d1 execute <NEW_SUPER_ADMIN_DATABASE_NAME> --remote --file=migrations/super-admin/0001_initial_schema.sql
```

Then configure the Pages/Workers binding as `SUPER_ADMIN_DB`. The actual database creation, binding, and migration execution are Cloudflare account actions and are not performed by this GitHub commit.

## Tables

- `super_admins`: administrator identities and password hashes (never plaintext passwords)
- `super_admin_sessions`: server-validated sessions
- `clients`: client records
- `websites`: client website projects and deployment metadata
- `pages`, `page_sections`: editable page structure and content
- `media`: metadata for files stored in object storage
- `services`: website service/catalog entries
- `website_settings`: per-website settings
- `activity_logs`: administrative activity history

All client-owned website content is scoped through `website_id`; API handlers must verify ownership/scope on every request.
