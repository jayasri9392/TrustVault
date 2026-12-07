const crypto = require('crypto');
const bcrypt = require('bcrypt');
const { User } = require('../models');
const { AppError } = require('../middleware/errorHandler');
const { logEvent, AUDIT_ACTIONS } = require('./auditService');

// Cached valid dummy bcrypt hashes keyed by cost factor so unknown-email logins
// perform the exact same bcrypt work factor as real account verification.
const dummyBcryptHashCache = new Map();

function getBcryptCost() {
  const parsed = Number(process.env.BCRYPT_COST || 12);
  if (!Number.isFinite(parsed) || parsed < 10 || parsed > 15) {
    return 12;
  }
  return Math.floor(parsed);
}

async function getDummyBcryptHash(cost = getBcryptCost()) {
  if (!dummyBcryptHashCache.has(cost)) {
    const promise = bcrypt.hash(crypto.randomBytes(32).toString('hex'), cost).catch((err) => {
      dummyBcryptHashCache.delete(cost);
      throw err;
    });
    dummyBcryptHashCache.set(cost, promise);
  }
  return dummyBcryptHashCache.get(cost);
}

function sanitizeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    created_at: user.created_at,
  };
}

async function registerUser({ name, email, password }) {
  const existing = await User.findOne({ where: { email } });
  if (existing) {
    throw new AppError('An account with this email already exists.', 409, 'EMAIL_EXISTS');
  }

  const passwordHash = await bcrypt.hash(password, getBcryptCost());

  const user = await User.create({
    name,
    email,
    password_hash: passwordHash,
    role: 'user',
  });

  return sanitizeUser(user);
}

async function authenticateUser({ email, password }) {
  const user = await User.scope('withPassword').findOne({ where: { email } });

  if (!user) {
    const dummyHash = await getDummyBcryptHash(getBcryptCost());
    await bcrypt.compare(password, dummyHash);
    await logEvent(null, AUDIT_ACTIONS.LOGIN_FAILED, null, null);
    throw new AppError('Invalid email or password.', 401, 'INVALID_CREDENTIALS');
  }

  const matches = await bcrypt.compare(password, user.password_hash);
  if (!matches) {
    await logEvent(null, AUDIT_ACTIONS.LOGIN_FAILED, null, user.id);
    throw new AppError('Invalid email or password.', 401, 'INVALID_CREDENTIALS');
  }

  return sanitizeUser(user);
}

module.exports = {
  registerUser,
  authenticateUser,
  sanitizeUser,
  getBcryptCost,
  getDummyBcryptHash,
};
