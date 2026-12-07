require('dotenv').config();
const bcrypt = require('bcrypt');
const request = require('supertest');
const { createApp } = require('../src/app');
const { User, AuditLog, sequelize } = require('../src/models');
const { getBcryptCost, getDummyBcryptHash } = require('../src/services/authService');
const { verifyAuditChain, AUDIT_ACTIONS } = require('../src/services/auditService');

function uniqueEmail(prefix) {
  const rand = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  return `${prefix}.${rand}@trustvault.test`;
}

function extractSessionCookie(setCookieHeaders = []) {
  const match = setCookieHeaders.find((c) => c.startsWith('trustvault.sid='));
  return match || null;
}

describe('Phase 2: Authentication, Sessions, CSRF & Rate Limiting', () => {
  let app;
  let sessionPool;
  const createdPools = [];

  beforeAll(async () => {
    await sequelize.authenticate();
    const built = createApp({ env: 'test', loginRateLimitMax: 100 });
    app = built.app;
    sessionPool = built.sessionPool;
    createdPools.push(sessionPool);
  });

  afterAll(async () => {
    for (const pool of createdPools) {
      await pool.end();
    }
    await sequelize.close();
  });

  async function getAgentWithCsrf(targetApp = app) {
    const agent = request.agent(targetApp);
    const csrfRes = await agent.get('/api/auth/csrf').expect(200);
    expect(csrfRes.body.csrfToken).toMatch(/^[a-f0-9]{64}$/);
    return {
      agent,
      csrfToken: csrfRes.body.csrfToken,
      preAuthCookie: extractSessionCookie(csrfRes.headers['set-cookie']),
    };
  }

  test('CSRF protection blocks state-changing auth requests without a valid token', async () => {
    const email = uniqueEmail('csrf');

    // No session or CSRF token
    const noTokenRes = await request(app)
      .post('/api/auth/register')
      .send({
        name: 'CSRF Test',
        email,
        password: 'StrongPass123',
        confirmPassword: 'StrongPass123',
      })
      .expect(403);
    expect(noTokenRes.body.code).toBe('CSRF_INVALID');

    // Valid session cookie but wrong CSRF token
    const { agent } = await getAgentWithCsrf();
    const badTokenRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', 'invalid-csrf-token-value')
      .send({
        name: 'CSRF Test',
        email,
        password: 'StrongPass123',
        confirmPassword: 'StrongPass123',
      })
      .expect(403);
    expect(badTokenRes.body.code).toBe('CSRF_INVALID');
  });

  test('Successful registration hashes password with bcrypt, excludes password_hash, and forces user role', async () => {
    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('alice');

    const res = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Alice Vance',
        email,
        password: 'AlicePassword123',
        confirmPassword: 'AlicePassword123',
        role: 'admin', // Attempt privilege escalation via request body
      })
      .expect(201);

    expect(res.body.user).toBeDefined();
    expect(res.body.user.email).toBe(email.toLowerCase());
    expect(res.body.user.role).toBe('user');
    expect(res.body.user.password_hash).toBeUndefined();

    const dbUser = await User.scope('withPassword').findOne({ where: { email: email.toLowerCase() } });
    expect(dbUser).not.toBeNull();
    expect(dbUser.role).toBe('user');
    expect(dbUser.password_hash).not.toBe('AlicePassword123');
    expect(dbUser.password_hash).toMatch(/^\$2[aby]\$/);
  });

  test('Duplicate email registration is rejected with 409', async () => {
    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('dup');

    await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Dup User',
        email,
        password: 'DupPassword123',
        confirmPassword: 'DupPassword123',
      })
      .expect(201);

    const dupRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Dup User 2',
        email,
        password: 'DupPassword123',
        confirmPassword: 'DupPassword123',
      })
      .expect(409);

    expect(dupRes.body.code).toBe('EMAIL_EXISTS');
  });

  test('Validation rejects mismatched passwords and weak passwords', async () => {
    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('invalid');

    const mismatchRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Bad User',
        email,
        password: 'StrongPassword123',
        confirmPassword: 'DifferentPassword123',
      })
      .expect(400);
    expect(mismatchRes.body.code).toBe('VALIDATION_ERROR');

    const weakRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Weak User',
        email,
        password: 'short',
        confirmPassword: 'short',
      })
      .expect(400);
    expect(weakRes.body.code).toBe('VALIDATION_ERROR');
  });

  test('Valid login regenerates session ID, stores session in PostgreSQL, sets secure cookie flags, rotates CSRF, and logs LOGIN', async () => {
    const { agent, csrfToken, preAuthCookie } = await getAgentWithCsrf();
    const email = uniqueEmail('login_ok');

    const regRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Bob Login',
        email,
        password: 'BobPassword123',
        confirmPassword: 'BobPassword123',
      })
      .expect(201);

    const userId = regRes.body.user.id;

    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email,
        password: 'BobPassword123',
      })
      .expect(200);

    expect(loginRes.body.user.id).toBe(userId);
    expect(loginRes.body.user.password_hash).toBeUndefined();
    expect(loginRes.body.csrfToken).toMatch(/^[a-f0-9]{64}$/);
    expect(loginRes.body.csrfToken).not.toBe(csrfToken);

    const postAuthCookie = extractSessionCookie(loginRes.headers['set-cookie']);
    expect(postAuthCookie).not.toBeNull();
    expect(postAuthCookie).toContain('HttpOnly');
    expect(postAuthCookie).toContain('SameSite=Lax');

    // Session fixation protection: session cookie ID must change on login
    const preSid = preAuthCookie.split(';')[0];
    const postSid = postAuthCookie.split(';')[0];
    expect(postSid).not.toBe(preSid);

    // Verify session persisted in PostgreSQL session table
    const [sessionRows] = await sequelize.query(
      'SELECT sid, sess FROM "session" WHERE sess::text LIKE :pattern;',
      { replacements: { pattern: `%"userId":${userId}%` } }
    );
    expect(sessionRows.length).toBeGreaterThanOrEqual(1);

    // Verify /api/auth/me works with regenerated session
    const meRes = await agent.get('/api/auth/me').expect(200);
    expect(meRes.body.user.id).toBe(userId);
    expect(meRes.body.user.email).toBe(email.toLowerCase());

    // Verify LOGIN audit entry was created
    const loginAudit = await AuditLog.findAll({
      where: { actor_id: userId, action: AUDIT_ACTIONS.LOGIN },
    });
    expect(loginAudit.length).toBe(1);
  });

  test('Invalid login rejects credentials with 401 and records LOGIN_FAILED audit entry', async () => {
    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('login_fail');

    const regRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Charlie Fail',
        email,
        password: 'CharliePassword123',
        confirmPassword: 'CharliePassword123',
      })
      .expect(201);

    const userId = regRes.body.user.id;

    await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email,
        password: 'WrongPassword123',
      })
      .expect(401);

    await agent.get('/api/auth/me').expect(401);

    const failedAudit = await AuditLog.findAll({
      where: { target_user_id: userId, action: AUDIT_ACTIONS.LOGIN_FAILED },
    });
    expect(failedAudit.length).toBe(1);
  });

  test('Logout destroys PostgreSQL session and invalidates subsequent authenticated requests', async () => {
    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('logout');

    const regRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'Logout User',
        email,
        password: 'LogoutPass123',
        confirmPassword: 'LogoutPass123',
      })
      .expect(201);

    const userId = regRes.body.user.id;

    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({ email, password: 'LogoutPass123' })
      .expect(200);

    const postAuthCsrf = loginRes.body.csrfToken;

    // Logout requires valid CSRF token too
    await agent.post('/api/auth/logout').expect(403);

    await agent
      .post('/api/auth/logout')
      .set('X-CSRF-Token', postAuthCsrf)
      .expect(200);

    await agent.get('/api/auth/me').expect(401);

    const [sessionRows] = await sequelize.query(
      'SELECT sid FROM "session" WHERE sess::text LIKE :pattern;',
      { replacements: { pattern: `%"userId":${userId}%` } }
    );
    expect(sessionRows.length).toBe(0);

    const logoutAudit = await AuditLog.findAll({
      where: { actor_id: userId, action: AUDIT_ACTIONS.LOGOUT },
    });
    expect(logoutAudit.length).toBe(1);
  });

  test('Expired session is rejected on protected routes', async () => {
    const email = uniqueEmail('expire');
    const mainClient = await getAgentWithCsrf(app);

    await mainClient.agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', mainClient.csrfToken)
      .send({
        name: 'Expiry User',
        email,
        password: 'ExpiryPassword123',
        confirmPassword: 'ExpiryPassword123',
      })
      .expect(201);

    const shortSessionBuilt = createApp({
      env: 'test',
      sessionTtlMs: 1500,
      loginRateLimitMax: 100,
    });
    createdPools.push(shortSessionBuilt.sessionPool);

    const { agent, csrfToken } = await getAgentWithCsrf(shortSessionBuilt.app);

    await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({ email, password: 'ExpiryPassword123' })
      .expect(200);

    await agent.get('/api/auth/me').expect(200);

    // Wait beyond the 1500ms session TTL (exceeding HTTP cookie 1s resolution)
    await new Promise((resolve) => setTimeout(resolve, 1750));

    await agent.get('/api/auth/me').expect(401);
  });

  test('Login rate limiter blocks repeated brute-force login attempts with 429', async () => {
    const rateLimitedBuilt = createApp({
      env: 'test',
      loginRateLimitMax: 3,
    });
    createdPools.push(rateLimitedBuilt.sessionPool);

    const { agent, csrfToken } = await getAgentWithCsrf(rateLimitedBuilt.app);
    const email = uniqueEmail('ratelimit');

    for (let i = 0; i < 3; i += 1) {
      await agent
        .post('/api/auth/login')
        .set('X-CSRF-Token', csrfToken)
        .send({ email, password: 'WrongPassword123' })
        .expect(401);
    }

    const blockedRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({ email, password: 'WrongPassword123' })
      .expect(429);

    expect(blockedRes.body.code).toBe('RATE_LIMITED');
  });

  test('Dummy bcrypt comparison matches active bcrypt cost and UTF-8 passwords >72 bytes are rejected', async () => {
    const activeCost = getBcryptCost();
    const dummyHash = await getDummyBcryptHash(activeCost);
    expect(bcrypt.getRounds(dummyHash)).toBe(activeCost);

    const { agent, csrfToken } = await getAgentWithCsrf();
    const email = uniqueEmail('utf8_pw');

    // 43 UTF-16 code units, 83 UTF-8 bytes (> 72 bytes limit) -> rejected on register and login
    const over72BytePassword = `Aa1${'🔐'.repeat(20)}`;
    expect(over72BytePassword.length).toBeLessThanOrEqual(72);
    expect(Buffer.byteLength(over72BytePassword, 'utf8')).toBeGreaterThan(72);

    const regOverRes = await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'UTF8 Over',
        email,
        password: over72BytePassword,
        confirmPassword: over72BytePassword,
      })
      .expect(400);
    expect(regOverRes.body.code).toBe('VALIDATION_ERROR');

    const loginOverRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email,
        password: over72BytePassword,
      })
      .expect(400);
    expect(loginOverRes.body.code).toBe('VALIDATION_ERROR');

    // 71 UTF-8 bytes -> accepted cleanly on register and login
    const validUtf8Password = `Aa1${'🔐'.repeat(17)}`;
    expect(Buffer.byteLength(validUtf8Password, 'utf8')).toBeLessThanOrEqual(72);

    await agent
      .post('/api/auth/register')
      .set('X-CSRF-Token', csrfToken)
      .send({
        name: 'UTF8 Valid',
        email,
        password: validUtf8Password,
        confirmPassword: validUtf8Password,
      })
      .expect(201);

    await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', csrfToken)
      .send({
        email,
        password: validUtf8Password,
      })
      .expect(200);
  });

  test('Audit hash chain remains valid across all recorded auth events', async () => {
    const verification = await verifyAuditChain();
    expect(verification.valid).toBe(true);
    expect(verification.totalEntries).toBeGreaterThanOrEqual(3);
    expect(verification.invalidEntries).toEqual([]);
  });
});
