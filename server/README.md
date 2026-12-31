# AssetGrid Server Edition

A separate, dependency-free Node.js + SQLite starter for real multi-user IT asset operations. It is not the public GitHub Pages sample application. This branch does not publish a server or move sample data into the database.

## Local development

Requires Node.js 22.13+ (built-in node:sqlite) or 24. No npm install.

From the repository root, create an empty dedicated directory outside the repository, and initialize the first admin with an explicitly chosen username and strong password (14–128 characters):

```sh
export ASSETGRID_DATA_DIR="$HOME/.assetgrid-server"
export ASSETGRID_ADMIN_USERNAME="your-admin-name"
read -rs -p "New admin password: " ASSETGRID_ADMIN_PASSWORD; echo
export ASSETGRID_ADMIN_PASSWORD
node server/server.mjs
```

Open http://127.0.0.1:8787 and sign in using those credentials. The server creates the database and first administrator only if no active administrator exists. On later starts use the same external directory and omit bootstrap credentials. Stop with Ctrl+C, then unset ASSETGRID_ADMIN_PASSWORD in your shell. No passwords, records, session tokens, or backups are stored in the repository. Use synthetic records only until a deployment review is complete.

## Core workflows

- Admin: create users with role and team, create assets, assign to active staff of the asset's team, return, update status, delete unassigned assets, review audit events, create and restore a local backup.
- Manager: view and manage assets within their own team, list that team's active staff for assignment, update and review checklists, view team audit events. Cannot manage users or backups.
- Staff: see only equipment currently assigned to them and its checklist; update that checklist only while assigned. Cannot create, edit, assign, return or delete assets. Staff audit is limited to their own actions.
- Asset state: in stock, assigned, in repair, retired. Return assigned assets before other status changes. Retired assets cannot be reviewed or reactivated.
- Checklist: device specification, accessories, OS/patches, encryption, MDM, licenses, backup, network, physical condition, handover; pending/pass/fail/N/A, stored by asset. Manual review only; no security scan or automatic verification.
- Responsive UI, light/dark mode, status feedback, reference-tag search, server-backed data. No external traffic or provider integration.

## Security and data handling

All requests use parameterized SQLite operations and role checks. Local sessions are random opaque 256-bit tokens; only SHA-256 hashes are persisted, with an 8-hour expiry. Passwords use scrypt with unique random salts and are never returned. Mutations require exact same Origin and a session-bound CSRF token; cookies are HttpOnly and SameSite=Strict. Failed logins are rate-limited in-process by source IP and username. Content Security Policy disallows inline scripts and third-party resources.

Backups contain the full database logical snapshot, including password hashes and audit history. They are admin-triggered local files (0600) in the dedicated external data directory (0700). They are not exposed over HTTP. Only references created by this server are accepted for restore, which replaces records transactionally and invalidates all sessions. Treat backups as highly sensitive; encrypt at rest and restrict operators. Restore is destructive; confirm the target and take a separate backup first.

## Deployment boundary

Not production-ready or security-certified. Before real-company data: review and threat-model code, run penetration/security testing, provision TLS, set an approved exact HTTPS origin and secure cookies, isolate the service account, encrypt database/backups at rest, rotate secrets, implement password reset/rotation, MFA and revocation, durable distributed login throttling, operational monitoring, backup retention/offsite recovery and regular update review. Provide capacity limits, availability and recovery targets.

For a reviewed TLS reverse-proxy deployment use a trusted reverse proxy, bind to loopback, set ASSETGRID_ORIGIN to the external HTTPS URL and ASSETGRID_SECURE_COOKIE=1. Do not expose the raw HTTP listener to the Internet. No deployment or paid hosting is included.

## Tests

```sh
node --test server/server.test.mjs
npm test
```

Integration tests start real ephemeral HTTP servers and temporary SQLite databases outside the repo. They verify login and throttling, CSRF and Origin, secure cookies/logout, scoped access, role restrictions, inventory/assignment/checklists, hashed sessions and password salts, persistence on restart, backup/restore and session invalidation. Test-only credentials never seed the real app. Public sample tests run separately.
