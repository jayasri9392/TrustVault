const request = require('supertest');
const { User } = require('../../src/models');

function uniqueEmail(prefix) {
  const rand = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  return `${prefix}.${rand}@trustvault.test`;
}

async function createCsrfClient(app) {
  const agent = request.agent(app);
  const csrfRes = await agent.get('/api/auth/csrf').expect(200);
  return {
    agent,
    csrfToken: csrfRes.body.csrfToken,
  };
}

async function registerAndLogin(
  app,
  { name, emailPrefix = 'user', password = 'StrongPassword123', role = 'user' }
) {
  const { agent, csrfToken } = await createCsrfClient(app);
  const email = uniqueEmail(emailPrefix);

  const regRes = await agent
    .post('/api/auth/register')
    .set('X-CSRF-Token', csrfToken)
    .send({
      name,
      email,
      password,
      confirmPassword: password,
    })
    .expect(201);

  if (role === 'admin') {
    await User.update({ role: 'admin' }, { where: { id: regRes.body.user.id } });
  }

  const loginRes = await agent
    .post('/api/auth/login')
    .set('X-CSRF-Token', csrfToken)
    .send({ email, password })
    .expect(200);

  return {
    agent,
    user: loginRes.body.user,
    csrfToken: loginRes.body.csrfToken,
    registeredUser: regRes.body.user,
  };
}

module.exports = {
  uniqueEmail,
  createCsrfClient,
  registerAndLogin,
};
