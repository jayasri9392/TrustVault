const authService = require('../services/authService');
const { logEvent, AUDIT_ACTIONS } = require('../services/auditService');
const {
  validateRegistrationInput,
  validateLoginInput,
} = require('../validators/requestValidators');
const { getOrCreateCsrfToken, rotateCsrfToken } = require('../middleware/csrf');

function getCsrf(req, res, next) {
  const csrfToken = getOrCreateCsrfToken(req);
  return req.session.save((err) => {
    if (err) {
      return next(err);
    }
    return res.status(200).json({ csrfToken });
  });
}

async function register(req, res, next) {
  try {
    const validated = validateRegistrationInput(req.body);
    const user = await authService.registerUser(validated);
    return res.status(201).json({
      message: 'Account registered successfully.',
      user,
    });
  } catch (err) {
    return next(err);
  }
}

async function login(req, res, next) {
  try {
    const validated = validateLoginInput(req.body);
    const user = await authService.authenticateUser(validated);

    req.session.regenerate((regenErr) => {
      if (regenErr) {
        return next(regenErr);
      }

      req.session.userId = user.id;
      const csrfToken = rotateCsrfToken(req);

      return req.session.save(async (saveErr) => {
        if (saveErr) {
          return next(saveErr);
        }

        try {
          await logEvent(user.id, AUDIT_ACTIONS.LOGIN, null, null);
          return res.status(200).json({
            message: 'Logged in successfully.',
            user,
            csrfToken,
          });
        } catch (auditErr) {
          return next(auditErr);
        }
      });
    });
  } catch (err) {
    return next(err);
  }
}

function logout(req, res, next) {
  const actorId = req.user ? req.user.id : null;
  const isProduction = (process.env.NODE_ENV || 'development') === 'production';

  req.session.destroy(async (destroyErr) => {
    if (destroyErr) {
      return next(destroyErr);
    }

    res.clearCookie('trustvault.sid', {
      httpOnly: true,
      sameSite: 'lax',
      secure: isProduction || process.env.COOKIE_SECURE === 'true',
      path: '/',
    });

    try {
      if (actorId) {
        await logEvent(actorId, AUDIT_ACTIONS.LOGOUT, null, null);
      }
      return res.status(200).json({ message: 'Logged out successfully.' });
    } catch (auditErr) {
      return next(auditErr);
    }
  });
}

function me(req, res, next) {
  const csrfToken = getOrCreateCsrfToken(req);
  return req.session.save((err) => {
    if (err) {
      return next(err);
    }
    return res.status(200).json({
      user: req.user,
      csrfToken,
    });
  });
}

module.exports = {
  getCsrf,
  register,
  login,
  logout,
  me,
};
