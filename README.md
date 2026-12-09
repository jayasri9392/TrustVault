# TrustVault

Secure enterprise document-sharing web application demonstrating strict server-side authorization, private PostgreSQL `BYTEA` file storage, immediate access revocation, and a tamper-evident SHA-256 hash-chained audit trail.

---

**Live Demo:** https://trustvault-0gdm.onrender.com

---

## Project Overview & Problem Statement

Standard CRUD apps frequently leak confidential files through predictable file URLs, unauthenticated static folders, client-side permission hiding, or stale cached tokens after access is revoked. TrustVault solves this by treating the server and PostgreSQL database as the sole authority for every operation:

- Uploaded documents are stored privately in PostgreSQL `BYTEA` with **zero public file URLs**.
- Every view, download, share, revocation, deletion, and audit read runs a fresh, uncached database authorization check (`accessService.resolveAccess`).
- View-only recipients can inspect documents inline inside TrustVault but are blocked on the server (`403 Forbidden`) from downloading them.
- Revoking a share updates `shares.revoked_at` in PostgreSQL and immediately breaks all previously working URLs and document IDs (`404 Not Found`), while preserving share and audit history.
- Every security-relevant action is recorded in an append-only, SHA-256 hash-chained `audit_log` protected by PostgreSQL triggers (`UPDATE`, `DELETE`, and `TRUNCATE` prohibited).

---

## Key Features

- **Authentication & Sessions:** Registration, login, and logout backed by `bcrypt` password hashing (72-byte UTF-8 input validation, cost-matched dummy compare for unknown emails), PostgreSQL-stored `express-session` (`connect-pg-simple`), session ID regeneration on login, `HttpOnly` + `SameSite=Lax` + production `Secure` cookies, login/registration rate limiting (`express-rate-limit`), and session-bound synchronizer CSRF tokens.
- **Private Document Upload:** Memory-only upload parsing (`multer` 2.x), filename sanitization, 10 MB size cap, extension + magic-byte signature verification (`.pdf`, `.docx`, `.txt`, `.png`, `.jpg`/`.jpeg`), server-assigned MIME types, and transactional PostgreSQL `BYTEA` storage.
- **Centralized Server-Side Authorization:** Single source of truth in `src/services/accessService.js` returning `OWNER`, `ADMIN`, `DOWNLOAD`, `VIEW`, or `NONE` without caching.
- **Document Sharing & Immediate Revocation:** Grant `view` or `download` access via rate-limited exact email lookup and atomic `ON CONFLICT` upserts, upgrade/downgrade permissions, or revoke access immediately while preserving history and safely supporting re-sharing.
- **Tamper-Evident Audit Trail:** Transactional SHA-256 hash chaining serialized with `pg_advisory_xact_lock`, PostgreSQL `BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE` triggers, O(1) page-load summary counters, and on-demand `verifyAuditChain()` (`id ASC`) integrity verification via `/api/audit/verify` (with runtime `checkpointHmac` reporting `checkpointPersisted: false`).
- **Enterprise Web Interface:** Server-rendered EJS views with translucent dark-glass UI over the `SemanticBloom` backdrop, strict CSP (`script-src 'self'`, `upgrade-insecure-requests` enabled only in `production`), bundled PDF.js viewer + standard fonts (`/public/vendor/pdfjs-fonts`), My Documents, Shared With Me, Document Viewer, Manage Permissions, and filterable Audit History.

---

## Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript, EJS templates, inline SVG icons
- **Backend:** Node.js (`>=20`), Express.js, REST API + EJS views
- **Database:** PostgreSQL (Local development & test: PostgreSQL 19.0; Production on Render: PostgreSQL 18), Sequelize ORM, `sequelize-cli` migrations
- **Security:** `bcrypt`, `express-session`, `connect-pg-simple`, `helmet`, `express-rate-limit`, synchronizer CSRF middleware (`crypto.timingSafeEqual`), `multer` memory storage
- **Testing:** Jest, Supertest (isolated `trustvault_test` PostgreSQL database)
- **Hosting:** Render (Web Service + Managed PostgreSQL)

---

## Application Architecture

```text
TrustVault/
├── server.js                     # Entry point, DB connectivity check & graceful shutdown
├── render.yaml                   # Render production web service + PostgreSQL blueprint
├── migrations/                   # Versioned PostgreSQL tables, constraints, indexes & triggers
├── scripts/
│   ├── init-databases.js         # Creates dev and test PostgreSQL databases
│   ├── migrate.js                # Production-safe SequelizeMeta migration runner
│   └── db-check.js               # Verifies PostgreSQL connection and UTC clock
├── src/
│   ├── app.js                    # Express app, Helmet CSP, sessions, CSRF & route mounting
│   ├── config/
│   │   ├── database.js           # Sequelize PostgreSQL config (URI or discrete DB_* vars)
│   │   ├── sequelizeCli.js       # Sequelize CLI environment mapping
│   │   └── session.js            # PostgreSQL session store & secure cookie config
│   ├── middleware/
│   │   ├── requireAuth.js        # Verifies active session & reloads fresh DB user
│   │   ├── authorization.js      # Centralized route capability enforcement
│   │   ├── csrf.js               # Session-bound synchronizer CSRF verification
│   │   ├── uploadMiddleware.js   # Memory-only Multer 10 MB upload guard
│   │   └── errorHandler.js       # Safe error mapping without stack/SQL leaks
│   ├── models/                   # User, Document, Share, AuditLog Sequelize models
│   ├── services/
│   │   ├── authService.js        # bcrypt registration & timing-safe login verification
│   │   ├── fileService.js        # Filename sanitization, magic-byte check & Content-Disposition
│   │   ├── accessService.js      # Centralized uncached getAccess() / resolveAccess()
│   │   ├── documentService.js    # Transactional BYTEA upload, listings & deletion
│   │   ├── shareService.js       # User email search, grant, update & revocation
│   │   └── auditService.js       # Advisory-locked SHA-256 hash chain & verifyAuditChain()
│   ├── controllers/              # Auth, Document, Share, Audit & View controllers
│   ├── routes/                   # Auth, Document, Share, Audit & View routers
│   ├── validators/               # Strict input & parameter validation
│   ├── views/                    # EJS templates (auth, dashboard, documents, shared, audit)
│   └── public/                   # Static CSS & client JS only (never user documents)
└── tests/                        # Jest + Supertest integration & G1-G5 security suites
```

---

## Database Structure

1. **`users`**: `id`, `name`, `email` (unique), `password_hash`, `role` (`user` | `admin`), `created_at` (UTC).
2. **`documents`**: `id` (UUID PK), `owner_id` (FK -> `users.id`), `filename`, `mime_type`, `content` (`BYTEA`), `file_size`, `created_at` (UTC).
3. **`shares`**: `id`, `document_id` (FK -> `documents.id` `ON DELETE CASCADE`), `user_id` (FK -> `users.id`), `permission` (`view` | `download`), `granted_at`, `revoked_at` (nullable); unique constraint on `(document_id, user_id)`.
4. **`audit_log`**: `id` (BIGINT PK), `actor_id` (FK -> `users.id`), `action`, `document_id` (indexed UUID without cascade so audit history survives document deletion), `target_user_id` (FK -> `users.id`), `created_at` (UTC), `prev_hash`, `entry_hash`; protected by `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` PostgreSQL triggers.
5. **`session`**: `sid`, `sess`, `expire` for `connect-pg-simple`.

---

## Installation & Local Development

### 1. Prerequisites
- Node.js `>= 20` and npm
- PostgreSQL: Local development (`trustvault_dev`) & test (`trustvault_test`) verified on **PostgreSQL 19.0**; production Render database running **PostgreSQL 18**

### 2. Install Dependencies
```bash
npm install
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env` and populate your local values (never commit `.env`):
```bash
cp .env.example .env
```
Key variables:
- `NODE_ENV`: `development` | `test` | `production`
- `PORT`: Server port (default `3000`)
- `DATABASE_URL` / `TEST_DATABASE_URL` (or discrete `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_TEST_NAME`, `DB_USER`, `DB_PASSWORD`)
- `DB_SSL`: `false` locally, `true` in production (`DB_SSL_CA` optional PEM bundle for strict CA verification)
- `SESSION_SECRET`: Random 32+ character string (required in production)
- `AUDIT_HMAC_SECRET`: Random 32+ character HMAC secret for audit runtime digest computation (required in production)
- `MAX_UPLOAD_SIZE_BYTES`: `10485760` (10 MB)
- `BCRYPT_COST`: `12`

### 4. Initialize Databases & Run Migrations
```bash
node scripts/init-databases.js
npm run migrate
npm run migrate:test
node scripts/db-check.js
```

### 5. Start Development Server
```bash
npm run dev
```
Open `http://localhost:3000`.

---

## Running Automated Tests

All integration and security tests run against the isolated `trustvault_test` PostgreSQL database:
```bash
npm test
```
Test suites cover:
- `tests/phase1.setup.test.js`: Model scopes, associations, DB config, and migrations.
- `tests/auth.test.js`: Registration, duplicate email rejection, bcrypt hashing, session fixation regeneration, PostgreSQL session persistence, logout, session expiration, CSRF validation, and login rate limiting.
- `tests/upload.test.js`: Private `BYTEA` storage, magic-byte validation, path traversal sanitization, empty/oversized upload rejection, and upload audit events.
- `tests/authorization.test.js`: Centralized `getAccess()` (`OWNER`, `ADMIN`, `VIEW`, `DOWNLOAD`, `NONE`), IDOR / existence-oracle prevention (`404`), and owned/shared scoping.
- `tests/sharing.test.js`: **G3** view-only vs download enforcement, non-owner share refusal, safe response headers, and user email search.
- `tests/revocation.test.js`: **G2** immediate revocation blocking previously working URLs, re-sharing after revocation, and **G4** non-owner deletion refusal + audit preservation on owner delete.
- `tests/audit.test.js`: **G5** exact 1-per-action audit counts, rollback on audit failure, concurrent advisory-locked writes, PostgreSQL trigger enforcement (`UPDATE`/`DELETE`/`TRUNCATE`), and `verifyAuditChain()` tamper detection.
- `tests/security.test.js`: Helmet CSP headers, UI route protection, XSS escaping, unauthenticated REST denial, and SQL injection neutralization.

### Latest Test Results

- Test suites: 8 passed
- Tests: 52 passed
- Failed tests: 0
- JavaScript syntax checks: 48 files passed
- EJS template compilation: 16 templates passed

All automated tests completed successfully against the isolated PostgreSQL test database.

---

## REST API Reference

### Authentication (`/api/auth`)
| Method | Endpoint | Auth / CSRF | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/auth/csrf` | Public | Issues session-bound CSRF token |
| `POST` | `/api/auth/register` | CSRF + Rate limit | Registers new `user` account |
| `POST` | `/api/auth/login` | CSRF + Rate limit | Authenticates, regenerates session, rotates CSRF, logs `LOGIN` |
| `POST` | `/api/auth/logout` | Auth + CSRF | Destroys session, clears cookie, logs `LOGOUT` |
| `GET` | `/api/auth/me` | Auth | Returns current authenticated user & CSRF token |

### Documents & Sharing (`/api/documents`, `/api/users`)
| Method | Endpoint | Authorization | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/documents` | Auth + CSRF | Uploads validated file to PostgreSQL `BYTEA`, logs `UPLOAD` |
| `GET` | `/api/documents/owned` | Auth | Lists documents owned by current user |
| `GET` | `/api/documents/shared` | Auth | Lists active documents shared with current user |
| `GET` | `/api/documents/:id` | `VIEW`+ (`404` if `NONE`) | Returns document metadata & access level |
| `GET` | `/api/documents/:id/view` | `VIEW`+ | Streams file inline with `nosniff`, `no-store`, logs `VIEW` |
| `GET` | `/api/documents/:id/download` | `DOWNLOAD`+ (`403` for `VIEW`) | Streams file as attachment, logs `DOWNLOAD` |
| `DELETE` | `/api/documents/:id` | `OWNER` or `ADMIN` + CSRF | Deletes document & shares in transaction, preserves audit, logs `DELETE` |
| `GET` | `/api/users/search?email=` | Auth + Rate limit | Exact registered-email lookup (prevents user enumeration) |
| `POST` | `/api/documents/:id/shares` | `OWNER` or `ADMIN` + CSRF | Grants or reactivates share (`view` / `download`), logs `SHARE` |
| `GET` | `/api/documents/:id/shares` | `OWNER` or `ADMIN` | Lists share records & statuses |
| `PATCH` | `/api/documents/:id/shares/:userId` | `OWNER` or `ADMIN` + CSRF | Updates active share permission, logs `SHARE` |
| `DELETE` | `/api/documents/:id/shares/:userId` | `OWNER` or `ADMIN` + CSRF | Sets `revoked_at` immediately, logs `REVOKE` |

### Audit & Health (`/api/audit`, `/health`)
| Method | Endpoint | Authorization | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/documents/:id/audit` | `OWNER` or `ADMIN` | Document-scoped audit log with optional `?action=` filter |
| `GET` | `/api/audit` | Auth (role-scoped) | Admin sees all events; normal user sees only own docs & logins |
| `GET` | `/api/audit/verify` | Auth | Verifies SHA-256 hash chain integrity across `audit_log` |
| `GET` | `/health` | Public | Verifies application and PostgreSQL readiness |

---

## Security Controls Summary

See [THREATS.md](THREATS.md) for the full attack-to-control-to-test matrix and [PROMPTS.md](PROMPTS.md) for the AI engineering review log.

---

## Deployment on Render

1. Push the private GitHub repository (`jayasri9392/TrustVault`).
2. In Render, choose **New -> Blueprint** (using `render.yaml`) or create a **Web Service** + **PostgreSQL** database manually.
3. Configure environment variables (`NODE_ENV=production`, `DATABASE_URL`, `SESSION_SECRET`, `AUDIT_HMAC_SECRET`, `DB_SSL=true`).
4. Set Build Command: `npm ci --omit=dev` and Start Command: `node scripts/migrate.js && npm start`.
5. Set Health Check Path to `/health` and verify HTTPS, registration/login, private upload persistence across restarts, and G1–G5 behavior on the live URL.

---

## Demo Workflow

1. Register **Alice** (`alice@company.com`) and **Bob** (`bob@company.com`).
2. Sign in as Alice and upload a confidential PDF (`board-memo.pdf`). Confirm it is private (`0` shares).
3. Sign in as Bob in a separate private window — confirm Bob does not see Alice's document and receives `404` on `/documents/<id>` or `/api/documents/<id>/view`.
4. As Alice, share `board-memo.pdf` with Bob using **VIEW** permission.
5. As Bob, open the document inline (`200`), then test direct download (`/api/documents/<id>/download`) — confirm `403 Forbidden`.
6. As Alice, upgrade Bob to **DOWNLOAD**, verify Bob can download (`200`), then click **Revoke**.
7. As Bob, refresh Shared With Me and retry the previous document URLs — confirm immediate `404` rejection.
8. Open **Audit History** as Alice and click **Verify Hash Chain** to inspect the unbroken cryptographic audit log.

---

## Honest Limitations

- **VIEW-only document bytes & client-side capture:** Rendering documents inside the browser requires `GET /api/documents/:id/view` to return document bytes to authorized `VIEW` users. While TrustVault strictly blocks `GET /api/documents/:id/download` (`403`) and renders `VIEW`-only PDFs on canvas without download/print controls, it cannot stop a `VIEW` user from extracting bytes via browser DevTools/network requests or capturing screenshots/photos of rendered content. Similarly, revocation (`404`) stops future server access, not previously downloaded local copies.
- **Database superuser & runtime checkpoint HMAC:** PostgreSQL triggers (`prevent_audit_log_mutation`) and `verifyAuditChain()` protect against application-level modification and detect tampered rows. However, `/api/audit/verify` computes `checkpointHmac` dynamically on read (`checkpointPersisted: false`) rather than comparing against an external write-once store; a privileged attacker with both DB superuser credentials and `AUDIT_HMAC_SECRET` could disable triggers and recompute the chain unless checkpoints are anchored externally.
- **Render Postgres TLS verification:** `render.yaml` currently sets `DB_SSL_REJECT_UNAUTHORIZED="false"` for free managed Render PostgreSQL compatibility when no custom CA bundle is supplied; configure `DB_SSL_CA` and set `DB_SSL_REJECT_UNAUTHORIZED="true"` to verify database server certificates against a pinned CA.
- **DOCX structural validation:** Magic-byte validation verifies ZIP headers plus `[Content_Types].xml` and `word/` markers rather than executing a full OOXML schema parser.
