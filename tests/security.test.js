require('dotenv').config();
const request = require('supertest');
const { createApp } = require('../src/app');
const { sequelize } = require('../src/models');
const auditService = require('../src/services/auditService');
const { verifyAuditChain, resolveAuditHmacSecret } = auditService;
const { resolveSessionSecret } = require('../src/config/session');
const { createCsrfClient, registerAndLogin } = require('./helpers/testAuthHelper');

function buildPdf(label) {
  return Buffer.from(`%PDF-1.4\n% ${label}\n%%EOF`, 'utf8');
}

describe('Phases 8 & 9: UI Security, Headers, SQLi/XSS Defenses & End-to-End API Protection', () => {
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

    alice = await registerAndLogin(app, {
      name: 'Alice <script>alert(1)</script>',
      emailPrefix: 'alice_sec',
    });
    bob = await registerAndLogin(app, { name: 'Bob Sec', emailPrefix: 'bob_sec' });
    charlie = await registerAndLogin(app, { name: 'Charlie Sec', emailPrefix: 'charlie_sec' });
    admin = await registerAndLogin(app, {
      name: 'Admin Sec',
      emailPrefix: 'admin_sec',
      role: 'admin',
    });

    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', buildPdf('Sec Assessment Doc'), 'board-report.pdf')
      .expect(201);

    aliceDoc = uploadRes.body.document;

    await alice.agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ email: bob.user.email, permission: 'view' })
      .expect(201);
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('Health check reports DB connected and Helmet sets strict CSP without unsafe-inline scripts', async () => {
    const res = await request(app).get('/health').expect(200);
    expect(res.body).toEqual({ status: 'ok', database: 'connected' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['content-security-policy']).toContain("script-src 'self'");
    expect(res.headers['content-security-policy']).toContain("worker-src 'self'");
    expect(res.headers['content-security-policy']).not.toContain("script-src 'self' 'unsafe-inline'");
    expect(res.headers['content-security-policy']).not.toContain('upgrade-insecure-requests');
  });

  test('Production CSP enables upgrade-insecure-requests while non-production HTTP omits it', async () => {
    const prevSession = process.env.SESSION_SECRET;
    const prevHmac = process.env.AUDIT_HMAC_SECRET;
    process.env.SESSION_SECRET = 'p'.repeat(48);
    process.env.AUDIT_HMAC_SECRET = 'q'.repeat(48);

    const prodBuilt = createApp({ env: 'production', loginRateLimitMax: 100 });
    try {
      const prodRes = await request(prodBuilt.app).get('/health').expect(200);
      expect(prodRes.headers['content-security-policy']).toContain('upgrade-insecure-requests');
    } finally {
      await prodBuilt.sessionPool.end();
      if (prevSession === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSession;
      if (prevHmac === undefined) delete process.env.AUDIT_HMAC_SECRET;
      else process.env.AUDIT_HMAC_SECRET = prevHmac;
    }
  });

  test('Public and static asset routes work while private UI pages redirect unauthenticated users to /login', async () => {
    const publicLanding = await request(app).get('/').expect(200);
    const publicLogin = await request(app).get('/login').expect(200);
    const publicRegister = await request(app).get('/register').expect(200);
    for (const res of [publicLanding, publicLogin, publicRegister]) {
      expect(res.text).toContain('id="tv-semantic-bloom-host"');
      expect(res.text).toContain('src="/public/semantic-bloom/frame.html"');
    }

    const appCss = await request(app).get('/public/css/app.css').expect(200);
    expect(appCss.text).toContain('.tv-nav-link {');
    expect(appCss.text).toContain('backdrop-filter: blur(12px) saturate(135%)');
    expect(appCss.text).toContain('backdrop-filter: blur(14px) saturate(135%)');
    expect(appCss.text).toContain('rgba(8, 22, 48, 0.56)'); // Translucent dark-navy glass card
    expect(appCss.text).toContain('rgba(37, 99, 235, 0.86)'); // Blue primary glass
    expect(appCss.text).toContain('rgba(19, 49, 92, 0.88)'); // Navy glass
    expect(appCss.text).toContain('rgba(220, 38, 38, 0.84)'); // Red danger glass
    expect(appCss.text).toContain('rgba(21, 128, 61, 0.84)'); // Green success glass
    expect(appCss.text).toContain('@media (prefers-reduced-motion: reduce)');
    await request(app).get('/public/js/app.js').expect(200);
    await request(app).get('/public/js/semanticBloomHost.js').expect(200);
    const pdfViewerJs = await request(app).get('/public/js/pdfViewer.js').expect(200);
    expect(pdfViewerJs.text).toContain("standardFontDataUrl: '/public/vendor/pdfjs-fonts/'");
    await request(app).get('/public/vendor/pdfjs/pdf.min.mjs').expect(200);
    await request(app).get('/public/vendor/pdfjs/pdf.worker.min.mjs').expect(200);
    await request(app).get('/public/vendor/pdfjs-fonts/FoxitSerif.pfb').expect(200);
    await request(app).get('/public/vendor/pdfjs-fonts/LiberationSans-Regular.ttf').expect(200);

    const frameHtml = await request(app).get('/public/semantic-bloom/frame.html').expect(200);
    expect(frameHtml.text).toContain('TrustVault');
    expect(frameHtml.text).not.toContain('Codex');
    // CSP strictness: no inline <script> inside SemanticBloom frame
    expect(frameHtml.text).not.toMatch(/<script(?![^>]*\bsrc=)/i);
    await request(app).get('/public/semantic-bloom/frame.css').expect(200);
    await request(app).get('/public/semantic-bloom/frame.js').expect(200);

    const protectedPages = [
      '/dashboard',
      '/documents/owned',
      '/documents/shared',
      '/documents/upload',
      `/documents/${aliceDoc.id}`,
      `/documents/${aliceDoc.id}/permissions`,
      '/audit',
    ];

    for (const page of protectedPages) {
      const res = await request(app).get(page).expect(302);
      expect(res.headers.location).toBe('/login');
    }
  });

  test('Authenticated UI pages render with HTML-escaped output and enforce server-side access on UI routes', async () => {
    const dashRes = await alice.agent.get('/dashboard').expect(200);
    expect(dashRes.text).toContain('board-report.pdf');
    expect(dashRes.text).toContain('data-open-upload-modal');
    expect(dashRes.text).toContain('Upload Document');
    expect(dashRes.text).toContain(`href="/documents/${aliceDoc.id}/permissions"`);
    expect(dashRes.text).not.toContain('View Audit Trail');
    expect(dashRes.text).toContain('href="/audit">Audit History</a>');
    // XSS payload in Alice's name must be HTML-escaped, never raw <script>
    expect(dashRes.text).not.toContain('<script>alert(1)</script>');
    expect(dashRes.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');

    // Bob (no owned docs) sees Permissions link safely pointing to /documents/owned and keeps navbar Audit History
    const bobDashRes = await bob.agent.get('/dashboard').expect(200);
    expect(bobDashRes.text).toContain('href="/documents/owned"');
    expect(bobDashRes.text).not.toContain('View Audit Trail');
    expect(bobDashRes.text).toContain('href="/audit">Audit History</a>');

    const ownedPage = await alice.agent.get('/documents/owned').expect(200);
    const sharedPage = await alice.agent.get('/documents/shared').expect(200);
    const uploadPage = await alice.agent.get('/documents/upload').expect(200);
    const aliceDetails = await alice.agent.get(`/documents/${aliceDoc.id}`).expect(200);
    expect(aliceDetails.text).toContain('Download File');
    expect(aliceDetails.text).toContain('Open Raw Inline Stream');
    expect(aliceDetails.text).toContain(`<iframe class="tv-viewer-frame" src="/api/documents/${aliceDoc.id}/view"`);

    const permsPage = await alice.agent.get(`/documents/${aliceDoc.id}/permissions`).expect(200);
    const auditPage = await alice.agent.get('/audit').expect(200);

    for (const pageRes of [dashRes, ownedPage, sharedPage, uploadPage, aliceDetails, permsPage, auditPage]) {
      expect(pageRes.text).toContain('id="tv-semantic-bloom-host"');
      expect(pageRes.text).toContain('src="/public/semantic-bloom/frame.html"');
      expect(pageRes.text).not.toContain('sandbox="allow-scripts allow-same-origin"');
      expect(pageRes.text).not.toContain('GPT 6 Sol');
      expect(pageRes.text).not.toMatch(/(?:^|[\s"'])btn-sm\b/);
      expect(pageRes.text).not.toContain('color:var(--slate-600)');
    }

    // Dashboard and Audit History SSR pages must NOT trigger full verifyAuditChain() scans
    const verifySpy = jest.spyOn(auditService, 'verifyAuditChain');
    try {
      const ssrDash = await alice.agent.get('/dashboard').expect(200);
      expect(ssrDash.text).toContain('HASH-CHAINED');
      const ssrAudit = await alice.agent.get('/audit').expect(200);
      expect(ssrAudit.text).toContain('Verify Hash Chain');
      expect(verifySpy).not.toHaveBeenCalled();

      await alice.agent.get('/api/audit/verify').expect(200);
      expect(verifySpy).toHaveBeenCalledTimes(1);
    } finally {
      verifySpy.mockRestore();
    }

    // Bob (VIEW only) gets restricted canvas viewer (no native PDF iframe, no Download File, no raw stream link)
    const bobDetails = await bob.agent.get(`/documents/${aliceDoc.id}`).expect(200);
    expect(bobDetails.text).toContain('id="tv-restricted-pdf-viewer"');
    expect(bobDetails.text).toContain('/public/js/pdfViewer.js');
    expect(bobDetails.text).toContain('Download and print controls are disabled in the viewer');
    expect(bobDetails.text).not.toContain('Download File');
    expect(bobDetails.text).not.toContain('Open Raw Inline Stream');
    expect(bobDetails.text).not.toContain('tv-viewer-frame');
    expect(bobDetails.text).not.toContain(`src="/api/documents/${aliceDoc.id}/view"`);
    await bob.agent.get(`/documents/${aliceDoc.id}/permissions`).expect(403);

    // Bob can still view inline stream via API (required by restricted canvas viewer) but cannot download
    await bob.agent.get(`/api/documents/${aliceDoc.id}/view`).expect(200);
    await bob.agent.get(`/api/documents/${aliceDoc.id}/download`).expect(403);

    // Upgrade Bob to DOWNLOAD -> viewer now restores full download & native frame controls
    await alice.agent
      .patch(`/api/documents/${aliceDoc.id}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ permission: 'download' })
      .expect(200);

    const bobDownloadDetails = await bob.agent.get(`/documents/${aliceDoc.id}`).expect(200);
    expect(bobDownloadDetails.text).toContain('Download File');
    expect(bobDownloadDetails.text).toContain('Open Raw Inline Stream');
    expect(bobDownloadDetails.text).toContain(`<iframe class="tv-viewer-frame" src="/api/documents/${aliceDoc.id}/view"`);
    await bob.agent.get(`/api/documents/${aliceDoc.id}/download`).expect(200);

    // Restore Bob back to VIEW for clean test isolation
    await alice.agent
      .patch(`/api/documents/${aliceDoc.id}/shares/${bob.user.id}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ permission: 'view' })
      .expect(200);

    // Charlie (no access) gets 404 on both document details and permissions pages
    await charlie.agent.get(`/documents/${aliceDoc.id}`).expect(404);
    await charlie.agent.get(`/documents/${aliceDoc.id}/permissions`).expect(404);

    // Admin can open document details and permissions
    await admin.agent.get(`/documents/${aliceDoc.id}/permissions`).expect(200);
  });

  test('All private REST API endpoints reject unauthenticated callers', async () => {
    const { agent, csrfToken } = await createCsrfClient(app);

    await agent.get('/api/auth/me').expect(401);
    await agent.get('/api/users/search?email=alice').expect(401);
    await agent.get('/api/documents/owned').expect(401);
    await agent.get('/api/documents/shared').expect(401);
    await agent.get(`/api/documents/${aliceDoc.id}`).expect(401);
    await agent.get(`/api/documents/${aliceDoc.id}/view`).expect(401);
    await agent.get(`/api/documents/${aliceDoc.id}/download`).expect(401);
    await agent.get(`/api/documents/${aliceDoc.id}/shares`).expect(401);
    await agent.get(`/api/documents/${aliceDoc.id}/audit`).expect(401);
    await agent.get('/api/audit').expect(401);
    await agent.get('/api/audit/verify').expect(401);

    await agent
      .post(`/api/documents/${aliceDoc.id}/shares`)
      .set('X-CSRF-Token', csrfToken)
      .send({ email: charlie.user.email, permission: 'view' })
      .expect(401);

    await agent
      .delete(`/api/documents/${aliceDoc.id}`)
      .set('X-CSRF-Token', csrfToken)
      .expect(401);
  });

  test('SQL injection payloads in parameters, search queries, and audit filters are safely neutralized', async () => {
    const sqliId = encodeURIComponent("' OR '1'='1");
    await charlie.agent.get(`/api/documents/${sqliId}`).expect(404);
    await charlie.agent.get(`/api/documents/${sqliId}/view`).expect(404);
    await charlie.agent.get(`/api/documents/${sqliId}/download`).expect(404);
    await charlie.agent.get(`/api/documents/${sqliId}/audit`).expect(404);

    // LIKE wildcard / SQLi attempt in user search
    const searchRes = await alice.agent
      .get(`/api/users/search?email=${encodeURIComponent("%%%' OR 1=1--")}`)
      .expect(200);
    expect(searchRes.body.users).toEqual([]);

    // Invalid action filter ignored safely
    const auditRes = await alice.agent
      .get(`/api/audit?action=${encodeURIComponent("UPLOAD' OR 1=1--")}`)
      .expect(200);
    expect(Array.isArray(auditRes.body.entries)).toBe(true);

    // Uploaded confidential files are never served statically under /public
    await alice.agent.get('/public/board-report.pdf').expect(404);
  });

  test('Production secret validation fails closed when SESSION_SECRET or AUDIT_HMAC_SECRET is missing or placeholder', () => {
    const prevSession = process.env.SESSION_SECRET;
    const prevHmac = process.env.AUDIT_HMAC_SECRET;

    try {
      process.env.SESSION_SECRET = 'REPLACE_WITH_LONG_RANDOM_SESSION_SECRET';
      expect(() => resolveSessionSecret('production')).toThrow(/SESSION_SECRET/);

      process.env.SESSION_SECRET = 'a'.repeat(48);
      expect(resolveSessionSecret('production')).toBe('a'.repeat(48));

      process.env.AUDIT_HMAC_SECRET = 'REPLACE_WITH_OPTIONAL_CHECKPOINT_HMAC_SECRET';
      expect(() => resolveAuditHmacSecret('production')).toThrow(/AUDIT_HMAC_SECRET/);

      delete process.env.AUDIT_HMAC_SECRET;
      expect(() => resolveAuditHmacSecret('production')).toThrow(/AUDIT_HMAC_SECRET/);

      process.env.AUDIT_HMAC_SECRET = 'b'.repeat(48);
      expect(resolveAuditHmacSecret('production')).toBe('b'.repeat(48));
    } finally {
      if (prevSession === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSession;
      if (prevHmac === undefined) delete process.env.AUDIT_HMAC_SECRET;
      else process.env.AUDIT_HMAC_SECRET = prevHmac;
    }
  });

  test('Final audit hash-chain integrity check passes across full test suite', async () => {
    const result = await verifyAuditChain();
    expect(result.valid).toBe(true);
    expect(result.invalidEntries).toEqual([]);
  });
});
