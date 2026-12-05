require('dotenv').config();
const crypto = require('crypto');
const { createApp } = require('../src/app');
const { Share, sequelize } = require('../src/models');
const { getAccess, ACCESS_LEVELS } = require('../src/services/accessService');
const { registerAndLogin } = require('./helpers/testAuthHelper');

function buildPdf(label) {
  return Buffer.from(`%PDF-1.4\n% ${label}\n%%EOF`, 'utf8');
}

describe('Phase 4: Centralized Authorization & Owner Verification', () => {
  let app;
  let sessionPool;
  let alice;
  let bob;
  let charlie;
  let admin;
  let aliceDoc;

  beforeAll(async () => {
    await sequelize.authenticate();
    const built = createApp({ env: 'test', loginRateLimitMax: 100 });
    app = built.app;
    sessionPool = built.sessionPool;

    alice = await registerAndLogin(app, { name: 'Alice Owner', emailPrefix: 'alice_authz' });
    bob = await registerAndLogin(app, { name: 'Bob User', emailPrefix: 'bob_authz' });
    charlie = await registerAndLogin(app, { name: 'Charlie User', emailPrefix: 'charlie_authz' });
    admin = await registerAndLogin(app, {
      name: 'Admin User',
      emailPrefix: 'admin_authz',
      role: 'admin',
    });

    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Alice Confidential'), 'confidential.pdf')
      .expect(201);

    aliceDoc = uploadRes.body.document;
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('getAccess returns OWNER for owner, ADMIN for admin, and NONE for unauthorized users or missing/invalid IDs', async () => {
    expect(await getAccess(alice.user, aliceDoc.id)).toBe(ACCESS_LEVELS.OWNER);
    expect(await getAccess(admin.user, aliceDoc.id)).toBe(ACCESS_LEVELS.ADMIN);
    expect(await getAccess(bob.user, aliceDoc.id)).toBe(ACCESS_LEVELS.NONE);
    expect(await getAccess(charlie.user, aliceDoc.id)).toBe(ACCESS_LEVELS.NONE);
    expect(await getAccess(alice.user, crypto.randomUUID())).toBe(ACCESS_LEVELS.NONE);
    expect(await getAccess(alice.user, "invalid-uuid' OR 1=1--")).toBe(ACCESS_LEVELS.NONE);
    expect(await getAccess(null, aliceDoc.id)).toBe(ACCESS_LEVELS.NONE);
  });

  test('getAccess reflects live database share state without caching (VIEW -> DOWNLOAD -> revoked NONE)', async () => {
    const share = await Share.create({
      document_id: aliceDoc.id,
      user_id: bob.user.id,
      permission: 'view',
    });

    expect(await getAccess(bob.user, aliceDoc.id)).toBe(ACCESS_LEVELS.VIEW);

    await share.update({ permission: 'download' });
    expect(await getAccess(bob.user, aliceDoc.id)).toBe(ACCESS_LEVELS.DOWNLOAD);

    await share.update({ revoked_at: new Date() });
    expect(await getAccess(bob.user, aliceDoc.id)).toBe(ACCESS_LEVELS.NONE);
  });

  test('GET /api/documents/:id returns 404 for unauthorized users and malformed/SQLi IDs (IDOR protection)', async () => {
    await alice.agent.get(`/api/documents/${aliceDoc.id}`).expect(200);
    await admin.agent.get(`/api/documents/${aliceDoc.id}`).expect(200);

    // Charlie has no access -> 404 to prevent existence oracle
    await charlie.agent.get(`/api/documents/${aliceDoc.id}`).expect(404);

    // Bob's earlier share was revoked -> 404
    await bob.agent.get(`/api/documents/${aliceDoc.id}`).expect(404);

    // Malformed UUID / SQL injection attempt -> 404 (never 500)
    await bob.agent
      .get(`/api/documents/${encodeURIComponent("' OR 1=1--")}`)
      .expect(404);
  });

  test('GET /api/documents/owned and /api/documents/shared scope results strictly to req.user.id without exposing BYTEA', async () => {
    await Share.create({
      document_id: aliceDoc.id,
      user_id: charlie.user.id,
      permission: 'view',
    });

    const aliceOwned = await alice.agent.get('/api/documents/owned').expect(200);
    const ownedDoc = aliceOwned.body.documents.find((d) => d.id === aliceDoc.id);
    expect(ownedDoc).toBeDefined();
    expect(ownedDoc.shared_count).toBe(1); // Only Charlie's active share; Bob's revoked share excluded
    expect(ownedDoc.content).toBeUndefined();

    const charlieOwned = await charlie.agent.get('/api/documents/owned').expect(200);
    expect(charlieOwned.body.documents.find((d) => d.id === aliceDoc.id)).toBeUndefined();

    const charlieShared = await charlie.agent.get('/api/documents/shared').expect(200);
    const sharedEntry = charlieShared.body.documents.find((d) => d.id === aliceDoc.id);
    expect(sharedEntry).toBeDefined();
    expect(sharedEntry.permission).toBe('VIEW');
    expect(sharedEntry.owner.name).toBe('Alice Owner');
    expect(sharedEntry.content).toBeUndefined();

    const bobShared = await bob.agent.get('/api/documents/shared').expect(200);
    expect(bobShared.body.documents.find((d) => d.id === aliceDoc.id)).toBeUndefined();
  });
});
