const crypto = require('crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

function getOrCreateCsrfToken(req) {
  if (!req.session) {
    throw new Error('Session middleware must be mounted before CSRF protection.');
  }
  if (!req.session.csrfToken) {
    req.session.csrfToken = generateCsrfToken();
  }
  return req.session.csrfToken;
}

function rotateCsrfToken(req) {
  if (!req.session) {
    throw new Error('Session middleware must be mounted before CSRF rotation.');
  }
  req.session.csrfToken = generateCsrfToken();
  return req.session.csrfToken;
}

function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function csrfProtection(req, res, next) {
  if (SAFE_METHODS.has(req.method)) {
    if (req.session && !req.session.csrfToken && req.session.userId) {
      req.session.csrfToken = generateCsrfToken();
    }
    return next();
  }

  const sessionToken = req.session && req.session.csrfToken;
  const submittedToken =
    req.get('x-csrf-token') ||
    (req.body && typeof req.body._csrf === 'string' ? req.body._csrf : null);

  if (!timingSafeEqualStrings(sessionToken, submittedToken)) {
    return res.status(403).json({
      error: 'Invalid or missing CSRF token.',
      code: 'CSRF_INVALID',
    });
  }

  return next();
}

module.exports = {
  csrfProtection,
  getOrCreateCsrfToken,
  rotateCsrfToken,
};
