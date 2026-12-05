require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { createApp } = require('../src/app');
const { Document, Share, AuditLog, sequelize } = require('../src/models');
const { verifyAuditChain, AUDIT_ACTIONS } = require('../src/services/auditService');
const { createCsrfClient, registerAndLogin } = require('./helpers/testAuthHelper');

function buildValidPdfBuffer(text = 'Confidential Test Document') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n% ${text}\n%%EOF`, 'utf8');
}

function buildValidPngBuffer() {
  return Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
}

function buildValidJpegBuffer() {
  return Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
}

function buildValidDocxBuffer() {
  // Minimal ZIP header + DOCX structural markers for signature validation
  return Buffer.concat([
    Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]),
    Buffer.from('[Content_Types].xml word/document.xml', 'ascii'),
  ]);
}

describe('Phase 3: Private Document Upload & PostgreSQL BYTEA Storage', () => {
  let app;
  let sessionPool;
  let alice;

  beforeAll(async () => {
    await sequelize.authenticate();
    const built = createApp({ env: 'test', loginRateLimitMax: 100 });
    app = built.app;
    sessionPool = built.sessionPool;
    alice = await registerAndLogin(app, { name: 'Alice Owner', emailPrefix: 'alice_up' });
  });

  afterAll(async () => {
    await sessionPool.end();
    await sequelize.close();
  });

  test('Unauthenticated client cannot upload a document', async () => {
    const { agent, csrfToken } = await createCsrfClient(app);

    await agent
      .post('/api/documents')
      .set('X-CSRF-Token', csrfToken)
      .attach('file', buildValidPdfBuffer(), 'secret.pdf')
      .expect(401);
  });

  test('Upload requires valid CSRF token', async () => {
    await alice.agent
      .post('/api/documents')
      .attach('file', buildValidPdfBuffer(), 'secret.pdf')
      .expect(403);
  });

  test('Authenticated user can upload PDF into PostgreSQL BYTEA private by default with single UPLOAD audit entry', async () => {
    const pdfBuf = buildValidPdfBuffer('Alice Board Memo');

    const res = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .field('owner_id', '999999') // Attempt owner_id spoofing
      .attach('file', pdfBuf, { filename: 'board-memo.pdf', contentType: 'application/octet-stream' })
      .expect(201);

    const doc = res.body.document;
    expect(doc.id).toMatch(/^[0-9a-f-]{36}$/i);
    expect(doc.owner_id).toBe(alice.user.id);
    expect(doc.filename).toBe('board-memo.pdf');
    expect(doc.mime_type).toBe('application/pdf');
    expect(doc.file_size).toBe(pdfBuf.length);
    expect(doc.content).toBeUndefined();

    // Verify stored privately in PostgreSQL BYTEA
    const dbDoc = await Document.scope('withContent').findByPk(doc.id);
    expect(dbDoc).not.toBeNull();
    expect(Buffer.isBuffer(dbDoc.content)).toBe(true);
    expect(dbDoc.content.equals(pdfBuf)).toBe(true);

    // Private by default: zero shares
    const shareCount = await Share.count({ where: { document_id: doc.id } });
    expect(shareCount).toBe(0);

    // Exactly one UPLOAD audit entry
    const uploadAudits = await AuditLog.findAll({
      where: { document_id: doc.id, action: AUDIT_ACTIONS.UPLOAD },
    });
    expect(uploadAudits.length).toBe(1);
    expect(uploadAudits[0].actor_id).toBe(alice.user.id);

    // Confirm nothing written to public directory
    const publicFiles = fs.readdirSync(path.join(__dirname, '..', 'src', 'public'), {
      recursive: true,
    });
    expect(publicFiles.some((f) => String(f).includes('board-memo'))).toBe(false);
  });

  test('Permits valid PNG, JPEG, TXT, and DOCX uploads with server-assigned MIME types', async () => {
    const cases = [
      { buf: buildValidPngBuffer(), name: 'diagram.png', expectedMime: 'image/png' },
      { buf: buildValidJpegBuffer(), name: 'scan.jpeg', expectedMime: 'image/jpeg' },
      { buf: Buffer.from('Plain confidential text\nLine 2', 'utf8'), name: 'notes.txt', expectedMime: 'text/plain' },
      { buf: buildValidDocxBuffer(), name: 'policy.docx', expectedMime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' },
    ];

    for (const item of cases) {
      const res = await alice.agent
        .post('/api/documents')
        .set('X-CSRF-Token', alice.csrfToken)
        .attach('file', item.buf, item.name)
        .expect(201);

      expect(res.body.document.mime_type).toBe(item.expectedMime);
      expect(res.body.document.file_size).toBe(item.buf.length);
    }
  });

  test('Rejects disallowed extensions and spoofed file signatures', async () => {
    // Disallowed HTML/JS/EXE extensions
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('<script>alert(1)</script>'), 'xss.html')
      .expect(400);

    // Executable/script bytes masquerading as .pdf
    const fakePdfRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('MZ\x90\x00<html>not a pdf</html>'), 'evil.pdf')
      .expect(400);
    expect(fakePdfRes.body.code).toBe('INVALID_FILE_SIGNATURE');

    // Binary NUL bytes masquerading as .txt
    const fakeTxtRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from([0x00, 0x01, 0x02, 0xff]), 'binary.txt')
      .expect(400);
    expect(fakeTxtRes.body.code).toBe('INVALID_FILE_SIGNATURE');

    // Plain ZIP masquerading as .docx (missing DOCX structure)
    const fakeDocxRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00]), 'archive.docx')
      .expect(400);
    expect(fakeDocxRes.body.code).toBe('INVALID_FILE_SIGNATURE');
  });

  test('Sanitizes path traversal filenames and rejects empty or oversized (>10 MB) files', async () => {
    const traversalRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('safe text', 'utf8'), '../../../etc/secret.txt')
      .expect(201);
    expect(traversalRes.body.document.filename).toBe('secret.txt');

    // Empty 0-byte upload
    const emptyRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.alloc(0), 'empty.txt')
      .expect(400);
    expect(emptyRes.body.code).toBe('EMPTY_FILE');

    // Oversized >10 MB upload
    const oversizedBuf = Buffer.alloc(10 * 1024 * 1024 + 1024, 0x41);
    const oversizedRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', oversizedBuf, 'huge.txt')
      .expect(413);
    expect(oversizedRes.body.code).toBe('FILE_TOO_LARGE');
  });

  test('Audit hash chain remains valid after upload operations', async () => {
    const verification = await verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.invalidEntries).toEqual([]);
  });
});
