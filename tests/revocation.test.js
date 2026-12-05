require('dotenv').config();
const { createApp } = require('../src/app');
const { Document, Share, AuditLog, sequelize } = require('../src/models');
const { verifyAuditChain, AUDIT_ACTIONS } = require('../src/services/auditService');
const { registerAndLogin } = require('./helpers/testAuthHelper');

function buildPdf(label) {
  return Buffer.from(`%PDF-1.4\n% ${label}\n%%EOF`, 'utf8');
}

describe('Phase 6: Immediate Access Revocation (G2) & Document Deletion (G4)', () => {
  let app;
  let sessionPool;
  let alice;
  let bob;
  let charlie;
  let admin;

  beforeAll(async () => {
    await sequelize.authenticate();
    const built = createApp({ env: 'test', loginRateLimitMax: 100 });
    app = built.app;
    sessionPool = built.sessionPool;

    alice = await registerAndLogin(app, { name: 'Alice Owner', emailPrefix: 'alice_rev' });
    bob = await registerAndLogin(app, { name: 'Bob Recipient', emailPrefix: 'bob_rev' });
    charlie = await registerAndLogin(app, { name: 'Charlie Stranger', emailPrefix: 'charlie_rev' });
    admin = await registerAndLogin(app, {
      name: 'Admin User',
      emailPrefix: 'admin_rev',
      role: 'admin',
    });
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('G2: Revocation immediately blocks previously working view, download, metadata, and shared-list access while preserving share & audit history', async () => {
    // 1. Alice uploads a document
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Secret Merger Plan'), 'merger-plan.pdf')
      .expect(201);

    const docId = uploadRes.body.document.id;

    // 2. Alice shares with Bob (download)
    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'download' })
      .expect(201);

    // 3. Bob accesses metadata, view, download, and shared list
    await bob.agent.get(`/api/documents/${docId}`).expect(200);
    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(200);

    const sharedBefore = await bob.agent.get('/api/documents/shared').expect(200);
    expect(sharedBefore.body.documents.some((d) => d.id === docId)).toBe(true);

    // 4. Alice revokes Bob's permission
    const revokeRes = await alice.agent
      .delete(`/api/documents/${docId}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    expect(revokeRes.body.share.status).toBe('REVOKED');
    expect(revokeRes.body.share.revoked_at).not.toBeNull();

    // Historical share row is preserved with revoked_at set
    const dbShare = await Share.findOne({
      where: { document_id: docId, user_id: bob.user.id },
    });
    expect(dbShare).not.toBeNull();
    expect(dbShare.revoked_at).not.toBeNull();

    // Exactly one REVOKE audit entry created
    const revokeAudits = await AuditLog.findAll({
      where: {
        actor_id: alice.user.id,
        document_id: docId,
        target_user_id: bob.user.id,
        action: AUDIT_ACTIONS.REVOKE,
      },
    });
    expect(revokeAudits.length).toBe(1);

    // 5. Bob retries exact same URLs -> all return 404 immediately
    await bob.agent.get(`/api/documents/${docId}`).expect(404);
    await bob.agent.get(`/api/documents/${docId}/view`).expect(404);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(404);

    // Document disappears from Bob's Shared With Me
    const sharedAfter = await bob.agent.get('/api/documents/shared').expect(200);
    expect(sharedAfter.body.documents.some((d) => d.id === docId)).toBe(false);

    // 6. Re-sharing after revocation safely reactivates access and preserves prior audit events
    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'view' })
      .expect(201);

    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(403);

    const shareAudits = await AuditLog.count({
      where: { document_id: docId, target_user_id: bob.user.id, action: AUDIT_ACTIONS.SHARE },
    });
    expect(shareAudits).toBe(2);
  });

  test('G4: Non-owners cannot revoke access or delete documents; owner deletion removes BYTEA and preserves audit history', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Delete Target'), 'delete-target.pdf')
      .expect(201);

    const docId = uploadRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'download' })
      .expect(201);

    // Bob (recipient with download) cannot revoke or delete -> 403
    await bob.agent
      .delete(`/api/documents/${docId}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .expect(403);

    await bob.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .expect(403);

    // Charlie (no access) cannot revoke or delete -> 404
    await charlie.agent
      .delete(`/api/documents/${docId}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

    await charlie.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

    // Alice (owner) deletes the document
    await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    // Stored document & BYTEA content and shares are removed
    expect(await Document.findByPk(docId)).toBeNull();
    expect(await Share.count({ where: { document_id: docId } })).toBe(0);

    // Subsequent requests fail with 404 for everyone
    await alice.agent.get(`/api/documents/${docId}`).expect(404);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(404);
    await admin.agent.get(`/api/documents/${docId}`).expect(404);

    // Audit history is preserved including UPLOAD, SHARE, and exactly one DELETE event
    const docAudits = await AuditLog.findAll({
      where: { document_id: docId },
      order: [['id', 'ASC']],
    });
    const actions = docAudits.map((a) => a.action);
    expect(actions).toEqual([AUDIT_ACTIONS.UPLOAD, AUDIT_ACTIONS.SHARE, AUDIT_ACTIONS.DELETE]);
  });

  test('Authorized admin can revoke a share and delete a document when policy allows', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Admin Managed'), 'admin-managed.pdf')
      .expect(201);

    const docId = uploadRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'view' })
      .expect(201);

    await admin.agent
      .delete(`/api/documents/${docId}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', admin.csrfToken)
      .expect(200);

    await bob.agent.get(`/api/documents/${docId}/view`).expect(404);

    await admin.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', admin.csrfToken)
      .expect(200);

    expect(await Document.findByPk(docId)).toBeNull();
  });

  test('Audit hash chain remains valid after revocations and document deletions', async () => {
    const verification = await verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.invalidEntries).toEqual([]);
  });
});
