const bcrypt = require('bcrypt');
const { User } = require('../models');
const { AppError } = require('../middleware/errorHandler');
const { logEvent, AUDIT_ACTIONS } = require('./auditService');

// Precomputed valid bcrypt hash used to equalize timing when email does not exist
const DUMMY_BCRYPT_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8u1q7o6aY9F7L1R9X3Q2v8M5Z0K1eW';

function getBcryptCost() {
  const parsed = Number(process.env.BCRYPT_COST || 12);
  if (!Number.isFinite(parsed) || parsed < 10 || parsed > 15) {
    return 12;
  }
  return Math.floor(parsed);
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
    await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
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
};
