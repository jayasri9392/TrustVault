const { User } = require('../models');

async function requireAuth(req, res, next) {
  try {
    if (!req.session || !req.session.userId) {
      if (req.originalUrl.startsWith('/api/') || req.xhr) {
        return res.status(401).json({ error: 'Authentication required.', code: 'UNAUTHENTICATED' });
      }
      return res.redirect('/login');
    }

    const user = await User.findByPk(req.session.userId);
    if (!user) {
      req.session.destroy(() => {});
      if (req.originalUrl.startsWith('/api/') || req.xhr) {
        return res.status(401).json({ error: 'Authentication required.', code: 'UNAUTHENTICATED' });
      }
      return res.redirect('/login');
    }

    req.user = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      created_at: user.created_at,
    };

    return next();
  } catch (err) {
    return next(err);
  }
}

module.exports = requireAuth;
