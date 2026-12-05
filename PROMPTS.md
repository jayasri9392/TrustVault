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
