require('dotenv').config();
const request = require('supertest');
const { createApp } = require('../src/app');
const { Document, AuditLog, sequelize } = require('../src/models');
const auditService = require('../src/services/auditService');
const documentService = require('../src/services/documentService');
const { registerAndLogin } = require('./helpers/testAuthHelper');

const { AUDIT_ACTIONS, verifyAuditChain, logEvent } = auditService;

function buildPdf(label) {
  return Buffer.from(`%PDF-1.4\n% ${label}\n%%EOF`, 'utf8');
}

describe('Phase 7: Transactional Audit Logging, Hash Chain & Append-Only Protection (G5)', () => {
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

    alice = await registerAndLogin(app, { name: 'Alice Owner', emailPrefix: 'alice_aud' });
    bob = await registerAndLogin(app, { name: 'Bob Recipient', emailPrefix: 'bob_aud' });
    charlie = await registerAndLogin(app, { name: 'Charlie Stranger', emailPrefix: 'charlie_aud' });
    admin = await registerAndLogin(app, {
      name: 'Admin Auditor',
      emailPrefix: 'admin_aud',
      role: 'admin',
    });
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('G5: Full document lifecycle generates exactly one audit entry per security event', async () => {
    // LOGIN already logged once for Alice
    const loginCount = await AuditLog.count({
      where: { actor_id: alice.user.id, action: AUDIT_ACTIONS.LOGIN },
    });
    expect(loginCount).toBe(1);

    // 1. UPLOAD
    const upRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Lifecycle Audit Doc'), 'lifecycle.pdf')
      .expect(201);
    const docId = upRes.body.document.id;

    // 2. SHARE
    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'download' })
      .expect(201);

    // 3. VIEW
    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);

    // 4. DOWNLOAD
    await bob.agent.get(`/api/documents/${docId}/download`).expect(200);

    // 5. REVOKE
    await alice.agent
      .delete(`/api/documents/${docId}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    // 6. DELETE
    await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    const entries = await AuditLog.findAll({
      where: { document_id: docId },
      order: [['id', 'ASC']],
    });

    expect(entries.map((e) => e.action)).toEqual([
      AUDIT_ACTIONS.UPLOAD,
      AUDIT_ACTIONS.SHARE,
      AUDIT_ACTIONS.VIEW,
      AUDIT_ACTIONS.DOWNLOAD,
      AUDIT_ACTIONS.REVOKE,
      AUDIT_ACTIONS.DELETE,
    ]);
  });

  test('Transactional rollback prevents orphaned document if audit logging fails', async () => {
    const uniqueName = `rollback_${Date.now()}.pdf`;
    const spy = jest
      .spyOn(auditService, 'logEvent')
      .mockRejectedValueOnce(new Error('Simulated audit log failure'));

    await expect(
      documentService.uploadDocument(alice.user.id, {
        originalname: uniqueName,
        buffer: buildPdf('Should Rollback'),
        size: 32,
      })
    ).rejects.toThrow('Simulated audit log failure');

    spy.mockRestore();

    const docInDb = await Document.findOne({ where: { filename: uniqueName } });
    expect(docInDb).toBeNull();
  });

  test('Concurrent audit writes serialize cleanly and preserve unbroken hash chain', async () => {
    await Promise.all(
      Array.from({ length: 10 }, () =>
        logEvent(alice.user.id, AUDIT_ACTIONS.VIEW, null, null)
      )
    );

    const result = await verifyAuditChain();
    expect(result.valid).toBe(true);
    expect(result.invalidEntries).toEqual([]);
  });

  test('PostgreSQL append-only triggers reject UPDATE, DELETE, and TRUNCATE on audit_log', async () => {
    const latest = await AuditLog.findOne({ order: [['id', 'DESC']] });
    expect(latest).not.toBeNull();

    await expect(
      sequelize.query('UPDATE audit_log SET action = :act WHERE id = :id;', {
        replacements: { act: 'TAMPERED', id: latest.id },
      })
    ).rejects.toThrow(/append-only/i);

    await expect(
      sequelize.query('DELETE FROM audit_log WHERE id = :id;', {
        replacements: { id: latest.id },
      })
    ).rejects.toThrow(/append-only/i);

    await expect(sequelize.query('TRUNCATE audit_log;')).rejects.toThrow(/append-only/i);
  });

  test('verifyAuditChain() detects modified or broken audit records', async () => {
    const latest = await AuditLog.findOne({ order: [['id', 'DESC']] });
    expect(latest).not.toBeNull();

    // Simulate privileged DB tampering inside a rolled-back transaction so test DB stays intact
    const t = await sequelize.transaction();
    try {
      await sequelize.query(
        'ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_no_update_delete;',
        { transaction: t }
      );
      await sequelize.query(
        "UPDATE audit_log SET action = 'FORGED_ACTION' WHERE id = :id;",
        { replacements: { id: latest.id }, transaction: t }
      );

      const tamperedCheck = await verifyAuditChain({ transaction: t });
      expect(tamperedCheck.valid).toBe(false);
      expect(tamperedCheck.invalidEntries.length).toBeGreaterThanOrEqual(1);
      expect(tamperedCheck.invalidEntries[0].id).toBe(Number(latest.id));
      expect(tamperedCheck.invalidEntries[0].issues).toContain('entry_hash_mismatch');
    } finally {
      await t.rollback();
    }

    // Confirm real committed DB chain remains valid after rollback
    const cleanCheck = await verifyAuditChain();
    expect(cleanCheck.valid).toBe(true);
  });

  test('Audit API restricts access by role and ownership; no update/delete audit endpoints exist', async () => {
    const upRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Audit Access Test'), 'audit-access.pdf')
      .expect(201);
    const docId = upRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'download' })
      .expect(201);

    // Unauthenticated rejected
    await request(app).get(`/api/documents/${docId}/audit`).expect(401);
    await request(app).get('/api/audit').expect(401);
    await request(app).get('/api/audit/verify').expect(401);

    // Bob (recipient with download) cannot read document audit -> 403
    await bob.agent.get(`/api/documents/${docId}/audit`).expect(403);

    // Charlie (stranger) cannot read document audit -> 404
    await charlie.agent.get(`/api/documents/${docId}/audit`).expect(404);

    // Owner (Alice) and Admin can read document audit with optional action filter
    const aliceDocAudit = await alice.agent
      .get(`/api/documents/${docId}/audit?action=UPLOAD`)
      .expect(200);
    expect(aliceDocAudit.body.entries.length).toBe(1);
    expect(aliceDocAudit.body.entries[0].action).toBe('UPLOAD');

    const adminDocAudit = await admin.agent
      .get(`/api/documents/${docId}/audit`)
      .expect(200);
    expect(adminDocAudit.body.entries.length).toBe(2);

    // Bob's /api/audit must NOT leak Alice's document or Alice's LOGIN events
    const bobAudit = await bob.agent.get('/api/audit').expect(200);
    expect(bobAudit.body.entries.some((e) => e.document_id === docId)).toBe(false);
    expect(
      bobAudit.body.entries.some(
        (e) => e.action === 'LOGIN' && e.actor && e.actor.id === alice.user.id
      )
    ).toBe(false);

    // Admin /api/audit sees Alice's document events
    const adminAudit = await admin.agent.get('/api/audit').expect(200);
    expect(adminAudit.body.entries.some((e) => e.document_id === docId)).toBe(true);

    // Verify endpoint reports chain integrity
    const verifyRes = await alice.agent.get('/api/audit/verify').expect(200);
    expect(verifyRes.body.valid).toBe(true);
    expect(verifyRes.body.invalidCount).toBe(0);
    expect(verifyRes.body.checkpointPersisted).toBe(false);
    expect(verifyRes.body.invalidEntries).toBeUndefined(); // Detailed entry IDs restricted to admin

    const adminVerifyRes = await admin.agent.get('/api/audit/verify').expect(200);
    expect(adminVerifyRes.body.valid).toBe(true);
    expect(adminVerifyRes.body.invalidEntries).toEqual([]);

    // Tampered created_at skew still evaluates rows strictly in id ASC order without false reordering cascade
    const latest = await AuditLog.findOne({ order: [['id', 'DESC']] });
    const t = await sequelize.transaction();
    try {
      await sequelize.query(
        'ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_no_update_delete;',
        { transaction: t }
      );
      await sequelize.query(
        "UPDATE audit_log SET created_at = '2000-01-01T00:00:00.000Z' WHERE id = :id;",
        { replacements: { id: latest.id }, transaction: t }
      );
      const skewCheck = await verifyAuditChain({ transaction: t });
      expect(skewCheck.valid).toBe(false);
      expect(skewCheck.invalidEntries.length).toBe(1);
      expect(skewCheck.invalidEntries[0].id).toBe(Number(latest.id));
      expect(skewCheck.invalidEntries[0].issues).toEqual(['entry_hash_mismatch']);
    } finally {
      await t.rollback();
    }

    // No update/delete endpoints on audit log
    await admin.agent
      .delete('/api/audit/1')
      .set('X-CSRF-Token', admin.csrfToken)
      .expect(404);
    await admin.agent
      .patch('/api/audit/1')
      .set('X-CSRF-Token', admin.csrfToken)
      .send({ action: 'HACKED' })
      .expect(404);
  });
});
