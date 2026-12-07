require('dotenv').config();
const { createApp } = require('../src/app');
const { Share, AuditLog, sequelize } = require('../src/models');
const { verifyAuditChain, AUDIT_ACTIONS } = require('../src/services/auditService');
const { registerAndLogin } = require('./helpers/testAuthHelper');

function buildPdf(label) {
  return Buffer.from(`%PDF-1.4\n% ${label}\n%%EOF`, 'utf8');
}

describe('Phase 5: Document View, Download, Sharing & Permission Enforcement (G3)', () => {
  let app;
  let sessionPool;
  let alice;
  let bob;
  let charlie;
  let admin;
  let aliceDoc;
  const pdfBytes = buildPdf('Quarterly Financial Report');

  beforeAll(async () => {
    await sequelize.authenticate();
    const built = createApp({ env: 'test', loginRateLimitMax: 100 });
    app = built.app;
    sessionPool = built.sessionPool;

    alice = await registerAndLogin(app, { name: 'Alice Owner', emailPrefix: 'alice_share' });
    bob = await registerAndLogin(app, { name: 'Bob Recipient', emailPrefix: 'bob_share' });
    charlie = await registerAndLogin(app, { name: 'Charlie Outsider', emailPrefix: 'charlie_share' });
    admin = await registerAndLogin(app, {
      name: 'Admin Auditor',
      emailPrefix: 'admin_share',
      role: 'admin',
    });

    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', pdfBytes, 'Q4"Report;test.pdf')
      .expect(201);

    aliceDoc = uploadRes.body.document;
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('User email search finds registered users safely without exposing password_hash', async () => {
    const res = await alice.agent
      .get(`/api/users/search?email=${encodeURIComponent(bob.user.email)}`)
      .expect(200);

    expect(res.body.users.length).toBe(1);
    expect(res.body.users[0]).toEqual({
      id: bob.user.id,
      name: bob.user.name,
      email: bob.user.email,
    });

    // Partial / substring / wildcard queries return empty list to prevent user directory enumeration
    const partialRes = await alice.agent
      .get(`/api/users/search?email=${encodeURIComponent(bob.user.email.slice(0, 8))}`)
      .expect(200);
    expect(partialRes.body.users).toEqual([]);

    const domainOnlyRes = await alice.agent
      .get(`/api/users/search?email=${encodeURIComponent('@trustvault.test')}`)
      .expect(200);
    expect(domainOnlyRes.body.users).toEqual([]);

    // Short query returns empty list to prevent directory scraping
    const shortRes = await alice.agent.get('/api/users/search?email=bo').expect(200);
    expect(shortRes.body.users).toEqual([]);
  });

  test('User email search endpoint enforces rate limiting against repeated enumeration probes', async () => {
    const limitedBuilt = createApp({
      env: 'test',
      loginRateLimitMax: 100,
      userSearchRateLimitMax: 3,
    });
    try {
      const caller = await registerAndLogin(limitedBuilt.app, {
        name: 'RateProbe',
        emailPrefix: 'rate_probe',
      });

      for (let i = 0; i < 3; i += 1) {
        await caller.agent
          .get(`/api/users/search?email=${encodeURIComponent(`nonexistent_${i}@trustvault.test`)}`)
          .expect(200);
      }

      const limitedRes = await caller.agent
        .get(`/api/users/search?email=${encodeURIComponent(bob.user.email)}`)
        .expect(429);
      expect(limitedRes.body.code).toBe('RATE_LIMITED');
    } finally {
      await limitedBuilt.sessionPool.end();
    }
  });

  test('Concurrent first-time share grants for the same recipient resolve atomically without unique constraint errors', async () => {
    const upRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', pdfBytes, 'concurrent-share.pdf')
      .expect(201);
    const freshDocId = upRes.body.document.id;

    const [resView, resDownload] = await Promise.all([
      alice.agent
        .post(`/api/documents/${freshDocId}/shares`)
        .set('X-CSRF-Token', alice.csrfToken)
        .send({ email: bob.user.email, permission: 'view' }),
      alice.agent
        .post(`/api/documents/${freshDocId}/shares`)
        .set('X-CSRF-Token', alice.csrfToken)
        .send({ email: bob.user.email, permission: 'download' }),
    ]);

    expect(resView.statusCode).toBe(201);
    expect(resDownload.statusCode).toBe(201);

    const rows = await Share.findAll({
      where: { document_id: freshDocId, user_id: bob.user.id },
    });
    expect(rows.length).toBe(1);
    expect(rows[0].revoked_at).toBeNull();
    expect(['view', 'download']).toContain(rows[0].permission);
  });

  test('Owner cannot share with self or use invalid permission levels', async () => {
    await alice.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: alice.user.email, permission: 'view' })
      .expect(400);

    await alice.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'admin' })
      .expect(400);
  });

  test('G3: View-only user can view inline with safe headers but cannot download (403); upgrade to download allows both', async () => {
    // 1. Alice grants Bob VIEW permission
    const shareRes = await alice.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'view' })
      .expect(201);

    expect(shareRes.body.share.permission).toBe('view');
    expect(shareRes.body.share.status).toBe('VIEW');

    // 2. Bob can view inline
    const viewRes = await bob.agent
      .get(`/api/documents/${aliceDoc.id}/view`)
      .expect(200);

    expect(viewRes.headers['x-content-type-options']).toBe('nosniff');
    expect(viewRes.headers['cache-control']).toContain('no-store');
    expect(viewRes.headers['content-type']).toContain('application/pdf');
    expect(viewRes.headers['content-disposition']).toMatch(/^inline; filename="/);
    expect(viewRes.headers['content-disposition']).not.toContain('\r');
    expect(viewRes.headers['content-disposition']).not.toContain('\n');
    expect(Buffer.compare(Buffer.from(viewRes.body), pdfBytes)).toBe(0);

    // 3. Bob CANNOT download while permission is VIEW
    const deniedDownload = await bob.agent
      .get(`/api/documents/${aliceDoc.id}/download`)
      .expect(403);
    expect(deniedDownload.body.code).toBe('FORBIDDEN');

    const bobDownloadsBefore = await AuditLog.count({
      where: {
        actor_id: bob.user.id,
        document_id: aliceDoc.id,
        action: AUDIT_ACTIONS.DOWNLOAD,
      },
    });
    expect(bobDownloadsBefore).toBe(0);

    // 4. Alice upgrades Bob to DOWNLOAD via PATCH
    const patchRes = await alice.agent
      .patch(`/api/documents/${aliceDoc.id}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ permission: 'download' })
      .expect(200);

    expect(patchRes.body.share.permission).toBe('download');
    expect(patchRes.body.share.status).toBe('DOWNLOAD');

    // 5. Bob can now view AND download
    await bob.agent.get(`/api/documents/${aliceDoc.id}/view`).expect(200);

    const dlRes = await bob.agent
      .get(`/api/documents/${aliceDoc.id}/download`)
      .expect(200);

    expect(dlRes.headers['x-content-type-options']).toBe('nosniff');
    expect(dlRes.headers['content-disposition']).toMatch(/^attachment; filename="/);
    expect(Buffer.compare(Buffer.from(dlRes.body), pdfBytes)).toBe(0);

    // Verify exact audit counts for Bob on this document
    const bobViews = await AuditLog.count({
      where: { actor_id: bob.user.id, document_id: aliceDoc.id, action: AUDIT_ACTIONS.VIEW },
    });
    const bobDownloads = await AuditLog.count({
      where: { actor_id: bob.user.id, document_id: aliceDoc.id, action: AUDIT_ACTIONS.DOWNLOAD },
    });
    const shareAudits = await AuditLog.count({
      where: {
        actor_id: alice.user.id,
        document_id: aliceDoc.id,
        target_user_id: bob.user.id,
        action: AUDIT_ACTIONS.SHARE,
      },
    });

    expect(bobViews).toBe(2);
    expect(bobDownloads).toBe(1);
    expect(shareAudits).toBe(2);
  });

  test('Non-owners (Bob with download, Charlie with none) cannot share, update, or list shares; Owner and Admin can', async () => {
    // Bob (recipient with download) is refused with 403
    await bob.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ email: charlie.user.email, permission: 'view' })
      .expect(403);

    await bob.agent
      .get(`/api/documents/${aliceDoc.id}/shares`)
      .expect(403);

    await bob.agent
      .patch(`/api/documents/${aliceDoc.id}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ permission: 'view' })
      .expect(403);

    // Charlie (no access) receives 404
    await charlie.agent.get(`/api/documents/${aliceDoc.id}/view`).expect(404);
    await charlie.agent.get(`/api/documents/${aliceDoc.id}/download`).expect(404);
    await charlie.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ email: charlie.user.email, permission: 'view' })
      .expect(404);

    // Owner and Admin can list shares and download
    const aliceShares = await alice.agent.get(`/api/documents/${aliceDoc.id}/shares`).expect(200);
    expect(aliceShares.body.shares.length).toBe(1);
    expect(aliceShares.body.shares[0].user.email).toBe(bob.user.email);

    await alice.agent.get(`/api/documents/${aliceDoc.id}/download`).expect(200);
    await admin.agent.get(`/api/documents/${aliceDoc.id}/download`).expect(200);
    await admin.agent.get(`/api/documents/${aliceDoc.id}/shares`).expect(200);
  });

  test('Audit hash chain remains valid after view, download, and share events', async () => {
    const verification = await verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.invalidEntries).toEqual([]);
  });
});
