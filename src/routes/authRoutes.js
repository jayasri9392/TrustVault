const express = require('express');
const rateLimit = require('express-rate-limit');
const authController = require('../controllers/authController');
const requireAuth = require('../middleware/requireAuth');

function createAuthRouter({ loginRateLimitMax } = {}) {
  const router = express.Router();

  const maxAttempts = Number.isFinite(loginRateLimitMax)
    ? loginRateLimitMax
    : Number(process.env.LOGIN_RATE_LIMIT_MAX || 10);

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: maxAttempts,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Too many login attempts. Please wait 15 minutes and try again.',
      code: 'RATE_LIMITED',
    },
  });

  const registerLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Too many registration attempts. Please try again later.',
      code: 'RATE_LIMITED',
    },
  });

  router.get('/csrf', authController.getCsrf);
  router.post('/register', registerLimiter, authController.register);
  router.post('/login', loginLimiter, authController.login);
  router.post('/logout', requireAuth, authController.logout);
  router.get('/me', requireAuth, authController.me);

  return router;
}

module.exports = createAuthRouter;
