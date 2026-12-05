const path = require('path');
const express = require('express');
const helmet = require('helmet');
const { sequelize } = require('./models');
const { createSessionMiddleware, resolveSessionSecret } = require('./config/session');
const { resolveAuditHmacSecret } = require('./services/auditService');
const { csrfProtection } = require('./middleware/csrf');
const { notFoundHandler, errorHandler } = require('./middleware/errorHandler');
const requireAuth = require('./middleware/requireAuth');
const shareController = require('./controllers/shareController');
const createAuthRouter = require('./routes/authRoutes');
const createDocumentRouter = require('./routes/documentRoutes');
const createShareRouter = require('./routes/shareRoutes');
const createAuditRouter = require('./routes/auditRoutes');
const createViewRouter = require('./routes/viewRoutes');

function createApp({ env = process.env.NODE_ENV || 'development', sessionTtlMs, loginRateLimitMax } = {}) {
  resolveSessionSecret(env);
  resolveAuditHmacSecret(env);

  const app = express();

  if (env === 'production') {
    app.set('trust proxy', 1);
  }

  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:'],
          workerSrc: ["'self'"],
          frameSrc: ["'self'"],
          objectSrc: ["'self'"],
          frameAncestors: ["'self'"],
        },
      },
    })
  );

  // Static assets only (CSS/JS/images + bundled PDF.js viewer) — never user-uploaded documents
  app.use(
    '/public/vendor/pdfjs',
    express.static(path.join(__dirname, '..', 'node_modules', 'pdfjs-dist', 'legacy', 'build'))
  );
  app.use('/public', express.static(path.join(__dirname, 'public')));

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '1mb' }));

  const { middleware: sessionMiddleware, pool: sessionPool } = createSessionMiddleware({
    env,
    ttlMs: sessionTtlMs,
  });
  app.use(sessionMiddleware);
  app.use(csrfProtection);

  app.get('/health', async (req, res) => {
    try {
      await sequelize.authenticate();
      return res.status(200).json({ status: 'ok', database: 'connected' });
    } catch {
      return res.status(503).json({ status: 'error', database: 'disconnected' });
    }
  });

  app.use('/api/auth', createAuthRouter({ loginRateLimitMax }));
  app.get('/api/users/search', requireAuth, shareController.searchUsers);
  app.use('/api/documents', createDocumentRouter());
  app.use('/api/documents', createShareRouter());
  app.use('/api', createAuditRouter());

  app.use('/', createViewRouter());

  app.use(notFoundHandler);
  app.use(errorHandler);

  return { app, sessionPool };
}

module.exports = { createApp };
