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
