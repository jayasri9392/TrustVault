const path = require('path');
const express = require('express');
const helmet = require('helmet');
const { sequelize } = require('./models');
const { createSessionMiddleware } = require('./config/session');
const { csrfProtection } = require('./middleware/csrf');
const { notFoundHandler, errorHandler } = require('./middleware/errorHandler');
const createAuthRouter = require('./routes/authRoutes');
const createDocumentRouter = require('./routes/documentRoutes');

function createApp({ env = process.env.NODE_ENV || 'development', sessionTtlMs, loginRateLimitMax } = {}) {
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
          objectSrc: ["'none'"],
          frameAncestors: ["'self'"],
        },
      },
    })
  );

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
  app.use('/api/documents', createDocumentRouter());

  app.use(notFoundHandler);
  app.use(errorHandler);

  return { app, sessionPool };
}

module.exports = { createApp };
