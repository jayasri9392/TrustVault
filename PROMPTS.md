# AI Prompt & Engineering Review Log (`PROMPTS.md`)

This document records genuine AI-assisted engineering interactions, security and architectural defects identified during review, how they were caught, and the exact fixes committed to Git.

---

## Entry 1 — Phase 1: Database Schema Design & Audit Log Foreign Key Integrity

- **Date:** 2026-12-05
- **What I asked the AI:** Design the PostgreSQL schema and Sequelize migrations for `users`, `documents`, `shares`, `audit_log`, and `session`, enforcing append-only audit logging and document deletion with preserved audit history.
- **What the AI generated:** Initial draft of `audit_log` migration with a standard foreign key from `audit_log.document_id` to `documents(id)`, alongside an append-only `BEFORE UPDATE OR DELETE` trigger on `audit_log` and a `DELETE /api/documents/:id` requirement that removes the document row and its `BYTEA` content while preserving audit history.
- **What was wrong with the generated result:**
  1. Putting `ON DELETE CASCADE` on `audit_log.document_id` would silently destroy audit entries when a document is deleted, violating the requirement to preserve audit history.
  2. Putting `ON DELETE SET NULL` would attempt to `UPDATE` existing `audit_log` rows during `DELETE FROM documents`, which would collide with the append-only `BEFORE UPDATE` trigger and break the SHA-256 hash chain.
  3. Putting `ON DELETE RESTRICT` would block `DELETE FROM documents` completely once any audit entry referenced that document.
  4. `npm install` with `multer@^1.4.5-lts.1` also flagged known CVEs in Multer 1.x (`npm warn deprecated multer@1.4.5-lts.2`).
- **How I identified the issue:** Cross-checked Part 4 (`audit_log.document_id`), Part 12 ("Delete the stored file content... Preserve audit history"), and Part 14 ("Create a database trigger that rejects UPDATE and DELETE operations on audit_log") during schema review, and inspected `npm install` security warnings.
- **What I changed:**
  - Kept `audit_log.document_id` as an indexed `UUID` column without a cascading/restricting FK to `documents(id)` so deleting a document row and its `BYTEA` payload cleans up `shares` (`ON DELETE CASCADE`) while leaving historical `audit_log` rows and their hash chain intact.
  - Added a `BEFORE TRUNCATE` statement-level trigger in `migrations/20261205000004-create-audit-log.js` in addition to `BEFORE UPDATE OR DELETE`.
  - Upgraded `multer` in `package.json` from `^1.4.5-lts.1` to `^2.0.0`.
- **GitHub commit link:** [`fdf7588`](https://github.com/jayasri9392/TrustVault/commit/fdf758867a39364aa93812677198c38e932aab1c)

---

## Entry 2 — Phase 2: Authentication, PostgreSQL Sessions, CSRF & Audit Serialization

- **Date:** 2026-12-05
- **What I asked the AI:** Implement server-side authentication, bcrypt password hashing, PostgreSQL-backed `express-session`, CSRF protection, login rate limiting, and audit logging for login/logout events with real-DB tests.
- **What the AI generated:**
  1. `auditService.js` initial design considered `SELECT ... FOR UPDATE` on the latest `audit_log` row, plus a session expiration test using a `200 ms` TTL.
  2. `authController.js` session regeneration on login and `csrf.js` synchronizer token middleware.
- **What was wrong with the generated result:**
  1. `SELECT ... FOR UPDATE` locks zero rows when `audit_log` is empty, creating a race condition if two concurrent requests insert the genesis/first audit entries simultaneously.
  2. The session expiration test initially used `sessionTtlMs: 200` for `register` + `login` + `me`, which failed with `403 CSRF_INVALID` on `POST /api/auth/register` because HTTP `Set-Cookie` `Expires` headers have 1-second resolution and `bcrypt` cost 12 hashing took ~280 ms.
  3. Keeping the pre-login CSRF token across `req.session.regenerate()` would leave the CSRF token unchanged after authentication.
- **How I identified the issue:**
  1. Reviewed PostgreSQL row-lock semantics on empty tables before writing `appendAuditEntry()`.
  2. Running `npm test` failed on `Expired session is rejected on protected routes` (`expected 201 "Created", got 403 "Forbidden"`).
- **What I changed:**
  - Serialized `audit_log` hash-chain appends using `SELECT pg_advisory_xact_lock(9042026)` inside the database transaction in `src/services/auditService.js`.
  - Rotated the CSRF token immediately after `req.session.regenerate()` in `src/controllers/authController.js` (`rotateCsrfToken(req)`).
  - Updated `tests/auth.test.js` to register on the main app and test session expiry on a `1500 ms` TTL app instance (exceeding HTTP cookie 1-second granularity), after which all 15 tests passed.
- **GitHub commit link:** [`8cbb754`](https://github.com/jayasri9392/TrustVault/commit/8cbb7549c374f4f88f24da984d868edc293cddb7)

---

## Entry 3 — Phase 4: Centralized Authorization & Existence-Oracle Prevention

- **Date:** 2026-12-05
- **What I asked the AI:** Implement `getAccess(user, documentId)` as a centralized, uncached database authorization check and wire `/api/documents/owned`, `/api/documents/shared`, and `/api/documents/:id`.
- **What the AI generated:** `accessService.js` (`resolveAccess`, `getAccess`) and `authorization.js` (`requireDocumentAccess`) plus `documentRoutes.js`.
- **What was wrong with the generated result:**
  1. Passing an arbitrary non-UUID string (such as `'owned'` or an injection string like `' OR 1=1--`) directly into PostgreSQL `UUID` primary key lookup would trigger a `SequelizeDatabaseError` (`invalid input syntax for type uuid`) and return `500` instead of a safe `404`.
  2. Registering `GET /api/documents/:id` before `/owned` and `/shared` would shadow those static routes in Express.
  3. Returning `403 Forbidden` when an unrelated user accesses an arbitrary UUID leaks whether that document UUID exists in the database.
- **How I identified the issue:** Reviewed PostgreSQL `UUID` type coercion behavior, Express route matching order, and Part 7/Part 19 G1 requirements before finalizing `accessService.js` and `documentRoutes.js`.
- **What I changed:**
  - Added strict `uuid.validate(documentId)` pre-check inside `resolveAccess()` so invalid/malformed IDs return `ACCESS_LEVELS.NONE` cleanly without touching PostgreSQL.
  - Mapped `ACCESS_LEVELS.NONE` to `404 DOCUMENT_NOT_FOUND` in `requireDocumentAccess()`, reserving `403 FORBIDDEN` only for callers who already have valid `VIEW`/`DOWNLOAD` access but attempt a higher-privilege action.
  - Ordered `/owned` and `/shared` ahead of `/:id` in `src/routes/documentRoutes.js` and verified with `tests/authorization.test.js`.
- **GitHub commit link:** [`53b97f8`](https://github.com/jayasri9392/TrustVault/commit/53b97f887a9d4518b7b0d4af6cf166c129dd3ba0)

---

## Entry 4 — Phase 5: PostgreSQL Row Locking on Joins & Safe File Headers

- **Date:** 2026-12-05
- **What I asked the AI:** Implement `GET /api/documents/:id/view`, `GET /api/documents/:id/download`, and `POST`/`GET`/`PATCH` sharing routes with transactional `SHARE` audit logging and safe response headers.
- **What the AI generated:** `shareService.js` (`updateSharePermission`) with `Share.findOne({ include: [{ model: User, as: 'recipient' }], transaction: t, lock: t.LOCK.UPDATE })`, plus `documentController.js` and `fileService.js`.
- **What was wrong with the generated result:** Executing `PATCH /api/documents/:id/shares/:userId` in `tests/sharing.test.js` threw a `500 Internal Server Error` because PostgreSQL rejects `FOR UPDATE` on the nullable side of a Sequelize `LEFT OUTER JOIN` (`include` + `lock: t.LOCK.UPDATE`).
- **How I identified the issue:** Real-DB Supertest execution in `tests/sharing.test.js` failed on the `PATCH` permission upgrade step (`expected 200 "OK", got 500 "Internal Server Error"`).
- **What I changed:**
  - Removed the `include` from the locked `Share.findOne(..., { lock: t.LOCK.UPDATE })` query in `src/services/shareService.js` and loaded the recipient user separately inside the same transaction.
  - Added `buildContentDisposition()` in `src/services/fileService.js` to strip CR/LF, quotes, and semicolons and emit RFC-5987 UTF-8 filenames alongside `X-Content-Type-Options: nosniff` and `Cache-Control: private, no-store`.
  - Re-ran `npm test`: all 31 tests across 5 suites passed.
- **GitHub commit link:** [`39e691a`](https://github.com/jayasri9392/TrustVault/commit/39e691a9d3c552e6b4e59ef4190fc7c86b5726ff)

---

## Entry 5 — Phase 7: Transactional Audit Rollback, Advisory Locking & Scoped Audit Queries

- **Date:** 2026-12-05
- **What I asked the AI:** Complete the tamper-evident audit logging API (`GET /api/audit`, `GET /api/documents/:id/audit`, `GET /api/audit/verify`) with transactional rollback guarantees, concurrent write safety, and owner/admin scoping.
- **What the AI generated:** Initial `documentService.js` and `shareService.js` imported `const { logEvent } = require('./auditService')`, plus an audit verification endpoint returning full `invalidEntries` details to any authenticated caller.
- **What was wrong with the generated result:**
  1. Returning detailed `invalidEntries` entry IDs from `/api/audit/verify` to non-admin users could leak internal audit record IDs belonging to other tenants.
  2. Non-admin `/api/audit` queries needed to preserve visibility of an owner's deleted documents (whose rows no longer exist in `documents`) without exposing other owners' records or login logs.
  3. Direct destructured `logEvent` imports prevented clean runtime interception when verifying transactional rollback in automated tests.
- **How I identified the issue:** Reviewed tenant-isolation rules in Part 15 and built real PostgreSQL rollback, concurrency, and trigger tests in `tests/audit.test.js`.
- **What I changed:**
  - Scoped `listAccessibleAuditLogs()` in `src/services/auditService.js` so normal users only see their own `LOGIN`/`LOGOUT` events and documents they currently own or originally uploaded (`UPLOAD` actor), while `admin` sees all records.
  - Restricted `invalidEntries` array details in `GET /api/audit/verify` to `role === 'admin'`, returning summary validity status and optional HMAC checkpoint to standard authenticated users.
  - Verified with `tests/audit.test.js` that simulated `logEvent` failures roll back document creation cleanly, 10 concurrent writes serialize cleanly via `pg_advisory_xact_lock`, PostgreSQL triggers reject `UPDATE`/`DELETE`/`TRUNCATE`, and `verifyAuditChain()` flags forged records.
- **GitHub commit link:** [`0a2e34e`](https://github.com/jayasri9392/TrustVault/commit/0a2e34e1919dde51cc218a2e32fa34edb89e5eeb)

---

## Entry 6 — Phases 8–10: Strict CSP Frontend, UI Authorization & Render Blueprint

- **Date:** 2026-12-05
- **What I asked the AI:** Build the enterprise EJS frontend pages (landing, auth, dashboard, My Documents, Shared With Me, Document Details, Share Modal, Manage Permissions, Audit History), add comprehensive security tests, and prepare Render deployment configuration.
- **What the AI generated:** EJS views, `src/public/js/app.js`, `src/public/css/app.css`, `viewController.js`, `tests/security.test.js`, `README.md`, and `render.yaml`.
- **What was wrong with the generated result:**
  1. Using external CDN scripts/styles or inline `<script>` blocks for CSRF injection would weaken Helmet's Content Security Policy (`script-src 'self'`).
  2. Serving inline PDF previews via `<iframe>` on `/documents/:id` requires explicit `frameSrc: ["'self'"]` and `objectSrc: ["'self'"]` in Helmet's CSP directives, otherwise modern browsers block same-origin document frame rendering.
- **How I identified the issue:** Audited Helmet CSP directives in `src/app.js` alongside the Document Details inline viewer and verified header assertions in `tests/security.test.js`.
- **What I changed:**
  - Removed all inline scripts by passing CSRF tokens via `<meta name="csrf-token">` and handling all interactions in `/public/js/app.js`, keeping `script-src 'self'` free of `'unsafe-inline'`.
  - Added `frameSrc: ["'self'"]` and `objectSrc: ["'self'"]` to Helmet CSP in `src/app.js` and enforced server-side access checks in `viewController.js` (`renderDocumentDetails`, `renderDocumentPermissions`).
  - Added `tests/security.test.js` proving XSS escaping, strict CSP headers, unauthenticated UI redirects, SQLi neutralization, and full G1–G5 protection (`47 passed` across 8 suites).
- **GitHub commit link:** [`e0c51ed`](https://github.com/jayasri9392/TrustVault/commit/e0c51edfb6ad3670578b017d0e2f3cf9c5d26a12)

---

## Entry 7 — Post-Deployment Security Fix: Embedded PDF Viewer Download/Print Bypass for VIEW-Only Users

- **Date:** 2026-12-05
- **What I asked the AI:** Investigate why `VIEW`-only users could still download a PDF via the embedded viewer toolbar's built-in download icon, hide/disable download and print controls for `VIEW`-only users while preserving viewing, and keep `/view` and `/download` server authorization intact.
- **What the AI generated:** Initial `src/views/documents/details.ejs` rendered `<iframe class="tv-viewer-frame" src="/api/documents/:id/view">` and an `"Open Raw Inline Stream"` link regardless of whether `canDownload` was `true` or `false`.
- **What was wrong with the generated result:** Even though `GET /api/documents/:id/download` returned `403`, browsers render `application/pdf` inside `<iframe>` (or in a new tab) using their native PDF plugin, which includes built-in Download and Print toolbar icons.
- **How I identified the issue:** Manual two-account reproduction (Owner + VIEW-only recipient) showed the Download File button was hidden, yet clicking the browser's embedded PDF toolbar icon downloaded the file.
- **What I changed:**
  - Installed `pdfjs-dist@4.10.38` and served its legacy browser build at `/public/vendor/pdfjs` with `workerSrc: ["'self'"]` in `src/app.js`.
  - Created `src/public/js/pdfViewer.js` and updated `src/views/documents/details.ejs` + `src/public/css/app.css` so `!canDownload` (`VIEW`-only) users render PDFs onto `<canvas>` elements with pagination and zoom only (removing `<iframe>`, `"Open Raw Inline Stream"`, download/print buttons, context-menu save, and print CSS output), while `OWNER`/`ADMIN`/`DOWNLOAD` retain full controls.
  - Added automated assertions in `tests/security.test.js` covering `OWNER`, `VIEW`, and `DOWNLOAD` viewer rendering and API enforcement, and documented the honest client-side screen-capture limitation.
- **GitHub commit link:** [`9b70f3f`](https://github.com/jayasri9392/TrustVault/commit/9b70f3f43e06b35f811ab73eca4b1e32415faf8b)

---

## Entry 8 — SemanticBloom Integration: Source Inspection, Padlock-and-Key Adaptation & Strict CSP Isolation

- **Date:** 2026-12-06
- **What I asked the AI:** Retrieve the ThreeUI `SemanticBloom` source bundle (`SHA-256 0e48ec9ed2c3`), brand it for `TrustVault`, replace the circular smoke organism with a glowing electric-blue/cyan padlock-and-key illustration across all pages without weakening CSP or breaking TrustVault functionality.
- **What the AI found & adapted:**
  1. Retrieved and verified the exact source bundle (`src/shaders/semantic-bloom/SemanticBloom.tsx`, `src/shaders/semantic-bloom/sources/design-f0ebbe02-7d8a-41fd-9041-a1124185c27b.html` matching `SHA-256 0e48ec9ed2c33f81...`, and `src/shaders/threeui.css`).
  2. Inspected `SemanticBloomProps` (`{ text, mode, size, opacity, className, style }`) and confirmed the original component supports customizing `text` (`Codex` -> `TrustVault`) but has **no** built-in prop or API to customize the `#bio-layer` particle geometry away from 50 wandering circular blobs.
  3. Rendering `SemanticBloom.tsx` verbatim via `srcDoc` with inline `<script>` would conflict with TrustVault's Express/EJS stack and strict Helmet CSP (`script-src 'self'`).
- **How I identified the issue:** Fetched and inspected the complete JSON source bundle and audited Helmet CSP + page foreground contrast before editing any templates.
- **What I changed:**
  - Stored the verbatim retrieved source files in `src/shaders/` for traceability.
  - Built a CSP-safe same-origin iframe runtime (`src/public/semantic-bloom/frame.html`, `frame.css`, `frame.js`) plus vanilla JS lifecycle host (`src/public/js/semanticBloomHost.js`) preserving `SemanticBloom`'s `scanText()`, `updateWordCoords()`, `Particle` animation loop, `postMessage` controls, `IntersectionObserver`, `visibilitychange`, and `prefers-reduced-motion` pause/static-frame behavior.
  - Replaced the wandering grey circular particles in `#bio-layer` with responsive padlock, shackle, center keyhole, and integrated key geometry traced by electric-blue and cyan particles.
  - Mounted the non-interactive background (`pointer-events: none; z-index: 0`) via `src/views/partials/head.ejs` and `footer.ejs`, adjusted `.tv-page-title`/`.tv-page-subtitle` contrast over the deep-navy backdrop in `src/public/css/app.css`, and updated `tests/security.test.js` (`48 passed` across 8 suites).
- **GitHub commit link:** [`032f20b`](https://github.com/jayasri9392/TrustVault/commit/032f20b6d040d7c6ed20c583a4e680cfbcf106e7)

---

## Entry 9 — GlassAiButton Visual Language Applied Across All TrustVault Buttons

- **Date:** 2026-12-06
- **What I asked the AI:** Retrieve the ThreeUI `GlassAiButton` source bundle (`SHA-256 a484571de316`), preserve the exact component files, and apply its glass theme consistently across all TrustVault buttons while strictly preserving each button's original color identity (blue, navy, red, neutral, green) and keeping Helmet CSP intact.
- **What the AI found:**
  1. Verified `src/shaders/glass-ai-button/GlassAiButton.tsx` (`sha256: 1a11cd583e856d3b...`) and `src/shaders/glass-ai-button/sources/glass-ai-button.html` (`sha256: a484571de316c05a...`).
  2. Each `GlassAiButton` instance mounts a full Three.js r170 WebGL 2 scene (`9,200` particles, `GPT 6 Sol` + brain trace) inside an inline `<script>` `srcDoc` iframe, which would exhaust WebGL contexts and violate Helmet's `script-src 'self'` CSP if instantiated for every table/form button.
- **What I changed:**
  - Stored the verbatim `GlassAiButton` files in `src/shaders/glass-ai-button/` alongside `src/shaders/threeui.css`.
  - Translated `GlassAiButton`'s frosted translucent surfaces, specular borders (`#ffffff45` / color-matched glow), `backdrop-filter: blur(12px)`, top-edge highlights, hover light-sweep reflections, tactile press feedback, and `prefers-reduced-motion` support into reusable CSS in `src/public/css/app.css` for `.tv-btn`, `.tv-btn-primary` (blue), `.tv-btn-navy` (navy), `.tv-btn-danger` (red), `.tv-btn-success` (green), `.tv-btn-outline` (neutral light), and `.tv-btn-outline-light` (dark-surface glass), preserving every button's original label, icon, and color identity.
  - Fixed three legacy `btn-sm` class typos to `tv-btn-sm` in `owned.ejs`, `permissions.ejs`, and `details.ejs`, and verified in `tests/security.test.js`.
- **GitHub commit link:** [`fcee419`](https://github.com/jayasri9392/TrustVault/commit/fcee41975c58d56bac6a97366224a431053b0c26) (followed by navbar glass polish in [`d30867a`](https://github.com/jayasri9392/TrustVault/commit/d30867a98949d6ab8cfd592d80838e4d2cdf1265))

---

## Entry 10 — Security, Performance, Correctness & Configuration Audit Remediation

- **Date:** 2026-12-07
- **What I asked the AI:** Investigate 13 source-code security, performance, correctness, and configuration findings across TrustVault (`authService`, `requestValidators`, `shareService`, `auditService`, `viewController`, `app.js`, `pdfViewer.js`, `database.js`, `head.ejs`, `.env`), verify which were real defects vs architectural boundaries, fix root causes without altering the UI design or features, add regression tests, and update `README.md` / `THREATS.md`.
- **What we found & addressed:**
  1. **True architectural boundaries documented honestly:** `GET /api/documents/:id/view` must deliver bytes to authorized `VIEW` browsers for rendering (`THREATS.md` / `README.md` clarify DevTools/network interception vs `/download` `403` enforcement); `checkpointHmac` (`checkpointPersisted: false`) is runtime-computed over the latest chain rather than externally anchored; `render.yaml` leaves `DB_SSL_REJECT_UNAUTHORIZED="false"` unless a pinned Render CA is provided via optional `DB_SSL_CA` in `src/config/database.js`.
  2. **Security & correctness fixes implemented:**
     - `src/services/shareService.js` + `src/app.js` + `src/views/partials/shareModal.ejs` + `src/public/js/app.js`: Replaced substring `Op.iLike` user search with exact normalized email lookup protected by `express-rate-limit`, eliminating directory enumeration; converted `grantOrUpdateShare` to atomic PostgreSQL `INSERT ... ON CONFLICT (document_id, user_id) DO UPDATE ... RETURNING` inside a transaction to eliminate concurrent first-time share race failures.
     - `src/services/auditService.js` + `src/controllers/auditController.js` + `src/controllers/viewController.js` + `src/views/dashboard/index.ejs` + `src/views/audit/index.ejs`: Strictly ordered `verifyAuditChain()` by `id ASC` matching `appendAuditEntry()` (`id DESC`), stopped running O(N) full-chain verification on every `GET /dashboard` and `GET /audit` render in favor of O(1) `getAuditSummary()` + on-demand `/api/audit/verify`, and surfaced `checkpointPersisted: false`.
     - `src/services/authService.js` + `src/validators/requestValidators.js`: Replaced the hardcoded cost-10 dummy bcrypt hash with a cached cost-matched `getDummyBcryptHash(getBcryptCost())`, and enforced `Buffer.byteLength(password, 'utf8') <= 72` on both registration and login.
     - `src/app.js` + `src/public/js/pdfViewer.js` + `src/views/partials/head.ejs` + `.env`: Scoped CSP `upgrade-insecure-requests` to `production` only, mounted `/public/vendor/pdfjs-fonts` and configured `standardFontDataUrl` in `pdfViewer.js`, removed the redundant `sandbox="allow-scripts allow-same-origin"` attribute on `#tv-semantic-bloom-frame`, and replaced local `.env` placeholder secrets with generated 96-hex-character random values.
- **GitHub commit link:** [`44e0a5e`](https://github.com/jayasri9392/TrustVault/commit/44e0a5e0cb7de20cc6b65408a38af649557ab001)
